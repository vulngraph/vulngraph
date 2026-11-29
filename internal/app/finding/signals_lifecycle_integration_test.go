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

// Exercise all three rollup branches through the production reader. Independent
// expected values cover enrichment-only changes and clearing, not just parity
// between two SQL plans that could share the same bug.
func TestSignalsRollupLatestLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("TEST_CLICKHOUSE_URL must name an isolated migrated database")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	now := time.Now().Truncate(time.Second)
	prefix := "signal-lifecycle-" + now.Format("150405") + time.Now().Format(".000000000")
	id := func(s string) string { return prefix + s }
	repo := NewCHRepo(ch)
	write := func(key, source, typ, severity, resource, check string, version time.Time, resolved bool) {
		t.Helper()
		resolution := time.Unix(0, 0)
		if resolved {
			resolution = version
		}
		require.NoError(t, ch.Exec(ctx, `INSERT INTO findings
		 (id,source,type,severity,resource_id,check_id,synced_at,resolved_at,detected_at)
		 VALUES (?,?,?,?,?,?,?,?,?)`, id(key), source, typ, severity, id(resource), check, version, resolution, version))
	}
	enrich := func(key string, score uint8, kev bool, version time.Time) {
		t.Helper()
		require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: id(key), Score: score, KnownExploited: kev, EnrichedAt: version}}))
	}
	edge := func(src, dst string, version time.Time) {
		t.Helper()
		require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges
		 (src_id,src_type,dst_id,dst_type,edge_type,synced_at)
		 VALUES (?,'ec2_instance',?,'package','runs_package',?)`, id(src), id(dst), version))
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, ch.Exec(cleanupCtx, "ALTER TABLE "+table+" DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
		require.NoError(t, ch.Exec(cleanupCtx, "ALTER TABLE graph_edges DELETE WHERE startsWith(src_id,?) SETTINGS mutations_sync=1", prefix))
	})
	check := func(want map[string]ResourceSignals) {
		t.Helper()
		all, err := repo.SignalsByResource(ctx)
		require.NoError(t, err)
		got := make(map[string]ResourceSignals)
		for key, value := range all {
			if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
				got[key[len(prefix):]] = value
			}
		}
		require.Equal(t, want, got)
	}
	write("priv-a", "cspm", "ciem_privesc", "high", "direct", "", now, false)
	write("priv-b", "cspm", "ciem_privesc", "high", "direct", "", now, false)
	write("scan", "nuclei", "nuclei", "critical", "direct", "", now, false)
	write("missing", "cspm", "misconfiguration", "high", "unenriched", "", now, false)
	write("pkg", "supply_chain", "vulnerability", "high", "package", "CVE-2026-10001", now, false)
	write("pkg-other", "supply_chain", "vulnerability", "high", "package", "CVE-2026-10002", now, false)
	enrich("priv-a", 30, false, now)
	enrich("priv-b", 40, false, now)
	enrich("scan", 95, true, now)
	enrich("pkg", 90, true, now)
	enrich("pkg-other", 60, false, now)
	enrich("orphan", 100, true, now)
	edge("runner-a", "package", now)
	edge("runner-a", "package", now.Add(time.Second))
	edge("runner-b", "package", now)
	edge("expired-runner", "package", now.Add(-72*time.Hour))
	check(map[string]ResourceSignals{
		"direct":     {MaxScore: 95, HasKEV: true, PrivescCount: 2, Exploitable: true},
		"unenriched": {}, "package": {MaxScore: 90, HasKEV: true, CveID: "CVE-2026-10001"},
		"runner-a": {MaxScore: 90, HasKEV: true}, "runner-b": {MaxScore: 90, HasKEV: true},
	})
	// Newer enrichment must win even when the old row arrives afterward.
	enrich("pkg", 20, false, now.Add(2*time.Second))
	enrich("pkg", 99, true, now.Add(time.Second))
	write("scan", "nuclei", "nuclei", "critical", "direct", "", now.Add(2*time.Second), true)
	write("scan", "nuclei", "nuclei", "critical", "direct", "", now.Add(time.Second), false)
	check(map[string]ResourceSignals{
		"direct": {MaxScore: 40, PrivescCount: 2}, "unenriched": {},
		"package": {MaxScore: 60, CveID: "CVE-2026-10002"},
	})
	write("pkg", "supply_chain", "vulnerability", "high", "package", "CVE-2026-10001", now.Add(3*time.Second), true)
	write("pkg-other", "supply_chain", "vulnerability", "high", "package", "CVE-2026-10002", now.Add(3*time.Second), true)
	check(map[string]ResourceSignals{"direct": {MaxScore: 40, PrivescCount: 2}, "unenriched": {}})
	write("pkg", "supply_chain", "vulnerability", "high", "package", "CVE-2026-10001", now.Add(4*time.Second), false)
	enrich("pkg", 80, true, now.Add(4*time.Second))
	check(map[string]ResourceSignals{
		"direct": {MaxScore: 40, PrivescCount: 2}, "unenriched": {},
		"package":  {MaxScore: 80, HasKEV: true, CveID: "CVE-2026-10001"},
		"runner-a": {MaxScore: 80, HasKEV: true}, "runner-b": {MaxScore: 80, HasKEV: true},
	})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	result, err := repo.SignalsByResource(canceled)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, result, "a failed rollup must not publish an empty clean result")
}
