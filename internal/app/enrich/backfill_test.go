package enrich

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// stored is a finding as a page read returns it: every enrichment output of
// its last enrichment, which a backfill carries forward.
func stored(id, resource, resourceType string, dependents uint16, read string) finding.Finding {
	return finding.Finding{
		ID: id, Source: "cspm", CheckID: "c-" + id, Type: "misconfiguration", ResourceID: resource, ResourceType: resourceType,
		Score: 61, ScoreBand: "pipeline", KnownExploited: true, Dependents: dependents, DependentsRead: read,
		Unused: true, SafetyClass: SafetyCaution, FixTarget: "console:1", MustFixClass: MustFixElevated,
		MustFixReason: "elevated: a reason", OwnerTeam: "team-a", OwnerSource: "tag", OwnerConfidence: "high",
		Environment: "prod", EnrichedAt: time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC),
	}
}

// The dependents backfill fills dependents_read and nothing else: a written
// row is the stored row carried forward with only that column and a version
// 1 ms past the one it copies, so every other output (the score, the
// must-fix class, the owner) is exactly what the last enrichment wrote. A
// row whose stored value is already right is filled without a write.
func TestDependentsBackfillWritesOnlyItsColumn(t *testing.T) {
	fw := &fakeFindingWriter{}
	svc := NewService(fw, &fakeSignalRepo{}, nil, WithSafetyProvider(&batchEstate{pageEstate: newPageEstate()}))
	rows := []finding.Finding{
		stored("role", "role-a", "iam_role", 1, ""),               // one federated principal: exact
		stored("img", "img-1", "container_image", 1, ""),          // a partly modelled type: floor
		stored("bucket", "b-1", "s3_bucket", 0, ""),               // dependents not modelled: unknown, as stored
		stored("gone", "not-in-inventory", "ec2_instance", 0, ""), // not in the inventory: unknown
		stored("nores", "", "", 0, ""),                            // no resource: unknown
		stored("done", "role-a", "iam_role", 1, finding.DependentsReadExact),
	}
	res, err := svc.Backfill(t.Context(), enrichcache.FieldDependents, rows)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"role", "img", "bucket", "gone", "nores", "done"}, res.Filled)
	require.Empty(t, res.Drifted)
	require.Empty(t, res.Unmeasured)

	require.Len(t, fw.recorded, 2, "only the rows whose stored value moved are written")
	want := map[string]string{"role": finding.DependentsReadExact, "img": finding.DependentsReadFloor}
	for _, got := range fw.recorded {
		var src finding.Finding
		for _, r := range rows {
			if r.ID == got.ID {
				src = r
			}
		}
		expected := finding.EnrichmentOf(src)
		expected.DependentsRead = want[got.ID]
		expected.EnrichedAt = src.EnrichedAt.Add(time.Millisecond)
		require.Equal(t, expected, got, "a backfill writes its column and carries every other one forward")
	}
}

// A dependents count that moved is drift: the safety class reads it, so the
// row goes to a re-score instead of being written with a verdict the class
// was not graded on. A row never enriched has nothing to carry forward and
// is re-scored too. A failed read leaves its rows unmeasured, unwritten and
// still due (they read unknown), never filled as clean.
func TestDependentsBackfillHandsDriftToARescore(t *testing.T) {
	fw := &fakeFindingWriter{}
	estate := &batchEstate{pageEstate: newPageEstate()}
	svc := NewService(fw, &fakeSignalRepo{}, nil, WithSafetyProvider(estate))
	never := stored("never", "role-a", "iam_role", 1, "")
	never.EnrichedAt = time.Unix(0, 0).UTC() // the LEFT JOIN epoch of a row never enriched
	res, err := svc.Backfill(t.Context(), enrichcache.FieldDependents, []finding.Finding{
		stored("moved", "role-a", "iam_role", 0, ""), never,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"moved", "never"}, res.Drifted)
	require.Empty(t, res.Filled)
	require.Empty(t, fw.recorded)

	estate.failEdges = true
	res, err = svc.Backfill(t.Context(), enrichcache.FieldDependents, []finding.Finding{
		stored("role", "role-a", "iam_role", 1, ""), stored("nores", "", "", 0, ""),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"role"}, res.Unmeasured)
	require.Equal(t, []string{"nores"}, res.Filled, "a row with no resource reads nothing, so no read can fail it")
	require.Empty(t, fw.recorded)

	estate.failEdges, estate.failRows = false, true
	res, err = svc.Backfill(t.Context(), enrichcache.FieldDependents, []finding.Finding{stored("role", "role-a", "iam_role", 1, "")})
	require.NoError(t, err)
	require.Equal(t, []string{"role"}, res.Unmeasured)
}

// The backfill decides what an enrichment would store for the same graph:
// the dependents verdict assessSafety computes.
func TestDependentsBackfillAgreesWithEnrichment(t *testing.T) {
	estate := &batchEstate{pageEstate: newPageEstate()}
	fw := &fakeFindingWriter{}
	svc := NewService(fw, &fakeSignalRepo{}, nil, WithSafetyProvider(estate))
	for _, tc := range []struct{ resource, typ string }{
		{"role-a", "iam_role"}, {"img-1", "container_image"}, {"b-1", "s3_bucket"},
		{"i-1", "ec2_instance"}, {"not-in-inventory", "ec2_instance"}, {"", ""},
	} {
		f := stored("f", tc.resource, tc.typ, 0, "")
		seed, _ := estate.Get(t.Context(), tc.resource)
		sig := assessSafety(t.Context(), estate, nil, f, seed, time.Now())
		f.Dependents = clampU16(sig.Dependents)
		fw.recorded = nil
		res, err := svc.Backfill(t.Context(), enrichcache.FieldDependents, []finding.Finding{f})
		require.NoError(t, err)
		require.Equal(t, []string{"f"}, res.Filled, tc.resource)
		got := f.DependentsRead
		if len(fw.recorded) == 1 {
			got = fw.recorded[0].DependentsRead
		}
		require.Equal(t, finding.DependentsReadOf(sig.DependentsKnown, sig.DependentsFloor), got, tc.resource)
	}
}

// Every field the registry declares backfilled has a backfill here, and no
// other field does: a backfilled field nothing can fill would leave its rows
// due forever, and the pass never recorded complete.
func TestEveryBackfilledFieldHasABackfill(t *testing.T) {
	svc := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, nil)
	for _, l := range enrichcache.Fields {
		_, err := svc.Backfill(t.Context(), l.Field, nil)
		if l.Backfill != nil {
			require.NoError(t, err, l.Field)
		} else {
			require.Error(t, err, "%s is re-scored, never backfilled", l.Field)
		}
	}
}
