//go:build integration

package finding

import (
	"context"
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
