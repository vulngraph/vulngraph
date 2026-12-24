package respond

import (
	"context"
	"testing"

	"github.com/vulngraph/vulngraph/internal/graphschema"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// typedSeedBlast answers like asset.Service: an unwalkable seed comes back
// alone with *asset.BlastUnwalkableError; any other seed reaches reach assets.
type typedSeedBlast struct {
	seedType string
	reach    int
	resolved int
}

func (b *typedSeedBlast) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{{ID: seedID, Type: b.seedType}}}
	if err := asset.BlastUnwalkable(b.seedType, ""); err != nil {
		return br, err
	}
	for range b.reach {
		br.Assets = append(br.Assets, asset.Asset{ID: "n", Type: "ec2_instance"})
	}
	return br, nil
}

func (b *typedSeedBlast) ResolveID(_ context.Context, id string) (string, error) {
	b.resolved++
	return id, nil
}

func TestBlastRadiusFor_UnwalkableSeedIsUnmeasuredWithReason(t *testing.T) {
	cases := []struct {
		seedType string
		known    bool
		count    int
	}{
		{"package", false, 0},
		{"elastic_ip", false, 0},
		{"ec2_instance", true, 2},
	}
	for _, c := range cases {
		t.Run(c.seedType, func(t *testing.T) {
			blast := &typedSeedBlast{seedType: c.seedType, reach: 2}
			svc := NewReadService(blast, nil, nil)
			br, known := svc.blastRadiusFor(context.Background(), "r-1")
			require.Equal(t, c.known, known)
			require.NotEmpty(t, br.Assets, "the seed is kept: it carries the provenance")
			assert.Zero(t, blast.resolved, "an unwalkable seed was found, so there is nothing to resolve")

			s := summarizeBlast(br, known, reachRisk{})
			assert.Equal(t, c.count, s.Count)
			if c.known {
				assert.Empty(t, s.UnmeasuredReason)
				return
			}
			assert.Equal(t, graphschema.BlastUnwalkedReason(c.seedType), s.UnmeasuredReason)
		})
	}
}

// A measured walk that holds an AWS identity is a floor: the summary carries
// it, and the decision fingerprint files it with the blast walk's own parts,
// so a measured full count's fingerprint does not move.
func TestSummarizeBlast_LowerBoundIsCarried(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "role", Type: "iam_role"}, {ID: "sec"}}, LowerBound: "assume grants are not modelled"}
	s := summarizeBlast(br, true, reachRisk{})
	assert.Equal(t, "assume grants are not modelled", s.LowerBound)
	assert.Empty(t, summarizeBlast(br, false, reachRisk{}).LowerBound, "an unmeasured walk is no floor")

	extra, sweep := ContextPack{Blast: s}.fingerprintParts()
	assert.Contains(t, sweep, "blast:lower_bound")
	assert.NotContains(t, extra, "blast:lower_bound")
	_, full := ContextPack{Blast: BlastSummary{Known: true, Count: 1}}.fingerprintParts()
	assert.NotContains(t, full, "blast:lower_bound")
}

// A failed walk carries no seed and so no structural reason: it stays the
// plain "lookup failed" unknown.
func TestSummarizeBlast_FailedWalkHasNoReason(t *testing.T) {
	s := summarizeBlast(asset.BlastRadius{}, false, reachRisk{})
	assert.False(t, s.Known)
	assert.Empty(t, s.UnmeasuredReason)
}

func TestLineageReachHint(t *testing.T) {
	unwalked := BlastSummary{UnmeasuredReason: "the graph does not walk package"}
	cases := []struct {
		name  string
		blast BlastSummary
		sc    *SupplyChainPath
		want  string
	}{
		{"no lineage read", unwalked, nil, ""},
		{"empty lineage", unwalked, &SupplyChainPath{}, ""},
		{"measured blast", BlastSummary{Known: true}, &SupplyChainPath{RepoIDs: []string{"r"}}, ""},
		{"lineage found", unwalked, &SupplyChainPath{RepoIDs: []string{"r"}, Workloads: make([]WorkloadSummary, 10), Running: 10},
			"; its reach runs through what ships it: repository_lineage lists repositories: 1, workloads and hosts: 10 (running it: 10)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, lineageReachHint(c.blast, c.sc))
		})
	}
}

// Decide hands the reasoner and the approver an unmeasured radius, never
// "0 reachable assets", for a package finding.
func TestDecide_UnwalkablePackageIsUnmeasured(t *testing.T) {
	audit := &fakeAudit{}
	svc := NewService(
		fakeReasoner{plan: Plan{ActionClass: ClassRemediate, Summary: "upgrade", Rationale: testRationale}},
		fakeGate{},
		fakeConfidence{},
		&typedSeedBlast{seedType: "package"},
		audit, nil, nil, nil,
	)
	f := finding.Finding{ID: "f-pkg", ResourceID: "pkg:npm/brotli@1.0.0", ResourceType: "package", Source: "supply_chain"}
	d, err := svc.Decide(context.Background(), f)
	require.NoError(t, err)
	assert.False(t, d.BlastRadiusKnown)
	assert.Zero(t, d.BlastRadius)
}
