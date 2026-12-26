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

// The graph-side privesc count (SignalsByResource) and the ClickHouse path
// (OpenPrivescCounts) put every privesc finding in the same bucket: the latest
// row's resource, type and resolution decide, so a finding that moved off a
// resource counts on its new one only. A finding id is written by one
// producer under one source, so the moves here keep their source.
func TestSignalsPrivescMatchesOpenPrivescCounts(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	const prefix = "privesc-parity-test-"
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
	write := func(id, typ, resource string, offset int, resolved time.Time) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		if resource != "" {
			resource = prefix + resource
		}
		require.NoError(t, r.Upsert(ctx, []Finding{{ID: prefix + id, Source: "cspm", Type: typ, CheckID: "check-" + id,
			ResourceID: resource, Severity: SeverityHigh, ResolvedAt: resolved, DetectedAt: base}}))
	}
	write("open", PrivescType, "a", 1, time.Time{})
	write("moved-off", PrivescType, "a", 1, time.Time{})
	write("moved-off", PrivescType, "b", 2, time.Time{})
	write("resolved", PrivescType, "a", 1, time.Time{})
	write("resolved", PrivescType, "a", 2, base)
	write("retyped-away", PrivescType, "b", 1, time.Time{})
	write("retyped-away", "vulnerability", "b", 2, time.Time{})
	write("cleared", PrivescType, "b", 1, time.Time{})
	write("cleared", PrivescType, "", 2, time.Time{}) // the latest row names no resource

	counts, err := r.OpenPrivescCounts(ctx, []string{prefix + "a", prefix + "b"})
	require.NoError(t, err)
	require.Equal(t, map[string]int{prefix + "a": 1, prefix + "b": 1}, counts, "a: open; b: moved-off (cleared no longer names b)")

	signals, err := r.SignalsByResource(ctx)
	require.NoError(t, err)
	for _, res := range []string{"a", "b"} {
		require.Equal(t, counts[prefix+res], signals[prefix+res].PrivescCount, "resource %s", res)
	}
}
