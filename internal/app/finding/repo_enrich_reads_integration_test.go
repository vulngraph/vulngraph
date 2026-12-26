//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

// The narrow enrich reads answer what the hydrated readers would: the latest
// row of every id decides, under any source.
func TestEnrichReadsLatestRowDecides(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	// Every row this test writes carries prefix, so it shares the database
	// with other tests and removes only its own rows.
	const prefix = "enrich-reads-test-"
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, ch.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,'"+prefix+"') SETTINGS mutations_sync=1"))
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	write := func(id, source, typ, resource string, offset int, resolved time.Time) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		require.NoError(t, r.Upsert(ctx, []Finding{{ID: prefix + id, Source: source, Type: typ, CheckID: "check-" + id,
			ResourceID: prefix + resource, Severity: SeverityHigh, ResolvedAt: resolved, DetectedAt: base}}))
	}
	write("open", "cspm", PrivescType, "a", 1, time.Time{})
	write("open-2", "cspm", PrivescType, "a", 1, time.Time{})
	write("resolved", "cspm", PrivescType, "a", 1, time.Time{})
	write("resolved", "cspm", PrivescType, "a", 2, base)
	write("moved-off", "cspm", PrivescType, "a", 1, time.Time{})
	write("moved-off", "other", PrivescType, "b", 2, time.Time{})
	write("moved-here", "cspm", PrivescType, "b", 1, time.Time{})
	write("moved-here", "cspm", PrivescType, "a", 2, time.Time{})
	write("cve", "osv", "vulnerability", "a", 1, time.Time{})
	write("only-b", "cspm", PrivescType, "b", 3, time.Time{})
	write("retyped-away", "cspm", PrivescType, "a", 1, time.Time{})
	write("retyped-away", "cspm", "vulnerability", "a", 2, time.Time{})
	write("retyped-onto", "cspm", "vulnerability", "a", 1, time.Time{})
	write("retyped-onto", "cspm", PrivescType, "a", 2, time.Time{})
	write("alert-only", AlertOnlySource, PrivescType, "a", 1, time.Time{})

	counts, err := r.OpenPrivescCounts(ctx, []string{prefix + "a", prefix + "b", prefix + "none"})
	require.NoError(t, err)
	require.Equal(t, map[string]int{prefix + "a": 4, prefix + "b": 2}, counts,
		"a: open, open-2, moved-here, retyped-onto; b: moved-off, only-b")

	// The hydrated reader agrees.
	full, err := r.ByResourceIDs(ctx, []string{prefix + "a", prefix + "b"})
	require.NoError(t, err)
	want := map[string]int{}
	for _, f := range full {
		if f.Type == PrivescType && !f.Resolved() && !f.AlertOnly() {
			want[f.ResourceID]++
		}
	}
	require.Equal(t, want, counts)

	// The graph-side rollup buckets privesc findings exactly as the
	// ClickHouse path does: moved-off counts on b only, never on a too.
	signals, err := r.SignalsByResource(ctx)
	require.NoError(t, err)
	require.Equal(t, counts[prefix+"a"], signals[prefix+"a"].PrivescCount)
	require.Equal(t, counts[prefix+"b"], signals[prefix+"b"].PrivescCount)

	// The resource counts total what the hydrated reader lists: an id whose
	// latest row moved off the resource is not counted on it.
	for _, resource := range []string{"a", "b"} {
		listed := 0
		for _, f := range full {
			if f.ResourceID == prefix+resource && !f.Resolved() {
				listed++
			}
		}
		rc, err := r.OpenCountsByResource(ctx, prefix+resource)
		require.NoError(t, err)
		require.Equal(t, listed, rc.Total, "resource %s", resource)
	}

	empty, err := r.OpenPrivescCounts(ctx, []string{prefix + "none"})
	require.NoError(t, err)
	require.Empty(t, empty)

	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{
		{ID: prefix + "open", KnownExploited: false, EnrichedAt: base.Add(time.Second)},
		{ID: prefix + "open", KnownExploited: true, EnrichedAt: base.Add(2 * time.Second)},
		{ID: prefix + "cve", KnownExploited: true, EnrichedAt: base.Add(time.Second)},
		{ID: prefix + "cve", KnownExploited: false, EnrichedAt: base.Add(2 * time.Second)},
	}))
	flags, err := r.KnownExploited(ctx, []string{prefix + "open", prefix + "cve", prefix + "open-2"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{prefix + "open": true}, flags, "the latest enrichment decides; none is unflagged")

	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err = r.OpenPrivescCounts(canceled, []string{prefix + "a"})
	require.Error(t, err, "a failed read is an error, never an empty map")
	_, err = r.KnownExploited(canceled, []string{prefix + "open"})
	require.Error(t, err)
}

// OpenByChecks and ResolutionStates answer what the hydrated readers they
// replace would (List by source and check, ByIDs): the latest row decides,
// and only the named metadata keys come back.
func TestCheckListingsLatestRowDecides(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	const prefix = "check-listing-test-"
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, ch.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,'"+prefix+"') SETTINGS mutations_sync=1"))
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	checkA, checkB := prefix+"CVE-A", prefix+"CVE-B"
	write := func(id, source, check string, offset int, resolved time.Time) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		require.NoError(t, r.Upsert(ctx, []Finding{{ID: prefix + id, Source: source, Type: "vulnerable_package", CheckID: check,
			ResourceID: prefix + "host", Severity: SeverityHigh, ResolvedAt: resolved, DetectedAt: base,
			Metadata: map[string]string{"package_finding_id": "pkg-" + id, "affected_instances": "2", "unrelated": "x"}}}))
	}
	write("open", "vm_vuln", checkA, 1, time.Time{})
	write("open-b", "vm_vuln", checkB, 1, time.Time{})
	write("resolved", "vm_vuln", checkA, 1, time.Time{})
	write("resolved", "vm_vuln", checkA, 2, base)
	write("reopened", "vm_vuln", checkA, 1, base)
	write("reopened", "vm_vuln", checkA, 2, time.Time{})
	write("moved-source", "vm_vuln", checkA, 1, time.Time{})
	write("moved-source", "supply_chain", checkA, 2, time.Time{})
	write("moved-check", "vm_vuln", checkA, 1, time.Time{})
	write("moved-check", "vm_vuln", checkB, 2, time.Time{})
	write("other-source", "supply_chain", checkA, 1, time.Time{})
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{
		{ID: prefix + "open", ScoreBand: "page", EnrichedAt: base.Add(time.Second)},
		{ID: prefix + "open", ScoreBand: "high", EnrichedAt: base.Add(2 * time.Second)},
	}))

	got, err := r.OpenByChecks(ctx, "vm_vuln", []string{checkA, checkB, prefix + "none"}, []string{"package_finding_id", "affected_instances"})
	require.NoError(t, err)
	members := map[string][]string{}
	for check, l := range got {
		require.False(t, l.Truncated)
		for _, m := range l.Members {
			require.Equal(t, check, m.CheckID)
			require.Equal(t, map[string]string{"package_finding_id": "pkg-" + m.ID[len(prefix):], "affected_instances": "2"}, m.Metadata,
				"only the named keys are read")
			members[check] = append(members[check], m.ID)
			if m.ID == prefix+"open" {
				require.Equal(t, "high", m.ScoreBand, "the latest enrichment decides")
			}
		}
	}
	require.ElementsMatch(t, []string{prefix + "open", prefix + "reopened", prefix + "moved-source"}, members[checkA],
		"the source scopes the versions read, as List's does: moved-source's vm_vuln row is still open on A")
	require.ElementsMatch(t, []string{prefix + "open-b", prefix + "moved-check"}, members[checkB])
	require.Contains(t, got, prefix+"none", "every check asked for is answered")
	require.Empty(t, got[prefix+"none"].Members)

	// The hydrated reader the fleet check used before agrees.
	for _, check := range []string{checkA, checkB} {
		listed, err := r.List(ctx, Filter{Source: "vm_vuln", CheckID: check, Limit: 200})
		require.NoError(t, err)
		var ids []string
		for _, f := range listed {
			ids = append(ids, f.ID)
		}
		require.ElementsMatch(t, ids, members[check], check)
	}

	ids := []string{prefix + "open", prefix + "resolved", prefix + "reopened", prefix + "moved-source", prefix + "gone"}
	states, err := r.ResolutionStates(ctx, ids)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{prefix + "open": false, prefix + "resolved": true, prefix + "reopened": false, prefix + "moved-source": false}, states,
		"the latest row decides; a missing id is absent")
	full, err := r.ByIDs(ctx, ids)
	require.NoError(t, err)
	want := map[string]bool{}
	for _, f := range full {
		want[f.ID] = f.Resolved()
	}
	require.Equal(t, want, states, "the hydrated recheck agrees")

	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err = r.OpenByChecks(canceled, "vm_vuln", []string{checkA}, []string{"package_finding_id"})
	require.Error(t, err, "a failed read is an error, never an empty listing")
	_, err = r.ResolutionStates(canceled, []string{prefix + "open"})
	require.Error(t, err)
}

// A listing returns the latest row's tags whole: a key the latest row
// dropped is not resurrected from an older one. A check past the cap is
// Truncated; one exactly at it is not.
func TestCheckListingsTagsAndCap(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	const prefix = "check-listing-cap-test-"
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, ch.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,'"+prefix+"') SETTINGS mutations_sync=1"))
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }), WithCheckMemberCap(2))
	write := func(id, check string, offset int, meta map[string]string) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		require.NoError(t, r.Upsert(ctx, []Finding{{ID: prefix + id, Source: "vm_vuln", Type: "vulnerable_package", CheckID: check,
			ResourceID: prefix + "host", Severity: SeverityHigh, DetectedAt: base, Metadata: meta}}))
	}
	keys := []string{"package_finding_id", "affected_instances"}
	tags, over, at := prefix+"CVE-TAGS", prefix+"CVE-OVER", prefix+"CVE-AT"
	write("shrunk", tags, 1, map[string]string{"package_finding_id": "pkg-old", "affected_instances": "3"})
	write("shrunk", tags, 2, map[string]string{"package_finding_id": "pkg-new"})
	for i := range 3 {
		write(fmt.Sprintf("over-%d", i), over, 1, map[string]string{"package_finding_id": "pkg"})
	}
	for i := range 2 {
		write(fmt.Sprintf("at-%d", i), at, 1, map[string]string{"package_finding_id": "pkg"})
	}

	got, err := r.OpenByChecks(ctx, "vm_vuln", []string{tags, over, at}, keys)
	require.NoError(t, err)
	require.Len(t, got[tags].Members, 1)
	require.Equal(t, map[string]string{"package_finding_id": "pkg-new"}, got[tags].Members[0].Metadata,
		"the latest row's tags, whole: affected_instances is not resurrected from v1")
	require.True(t, got[over].Truncated, "three members past a cap of two")
	require.Len(t, got[over].Members, 2)
	require.False(t, got[at].Truncated, "exactly at the cap is the whole set")
	require.Len(t, got[at].Members, 2)
}
