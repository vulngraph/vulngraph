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

func TestSweepKeysKeepProgressAcrossLifecycleChanges(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	prefix := fmt.Sprintf("sweep-keys-%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Second)
	write := func(suffix, source, severity string, version time.Time, resolved bool) {
		t.Helper()
		closed := time.Unix(0, 0)
		if resolved {
			closed = version
		}
		require.NoError(t, ch.Exec(ctx, `INSERT INTO findings (id,source,severity,title,resource_id,detected_at,synced_at,resolved_at)
		VALUES (?,?,?,?,?,?,?,?)`, prefix+suffix, source, severity, "revision-"+severity, prefix, version, version, closed))
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, ch.Exec(cleanup, "ALTER TABLE "+table+" DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
	})
	write("-a", prefix, "high", now, false)
	write("-b", prefix, "high", now, false)
	write("-c", prefix, "high", now, true)
	write("-b", prefix+"other", "low", now.Add(time.Second), false)
	ranges, err := repo.SweepRanges(ctx)
	require.NoError(t, err)
	var scope SweepRange
	for _, r := range ranges {
		if r.Source == prefix {
			scope = r
		}
	}
	require.Equal(t, prefix+"-c", scope.ThroughID)
	compare := func(after string, limit int, filter Filter) {
		t.Helper()
		if filter.Unenriched {
			// Cold selection can omit keys with no physical severity match.
			// Compare the complete eligible suffix, not identical page boundaries.
			var want, selected []string
			for cursor := after; ; {
				keys, e := repo.SweepKeys(ctx, scope, cursor, limit)
				require.NoError(t, e)
				eligible, e := repo.EligibleSweepKeys(ctx, scope.Source, keys.IDs, filter)
				require.NoError(t, e)
				want = append(want, eligible...)
				if keys.Done {
					break
				}
				require.Greater(t, keys.AfterID, cursor)
				cursor = keys.AfterID
			}
			for cursor := after; ; {
				keys, eligible, e := repo.SweepCandidates(ctx, scope, cursor, limit, filter)
				require.NoError(t, e)
				selected = append(selected, eligible...)
				if keys.Done {
					break
				}
				require.Greater(t, keys.AfterID, cursor)
				cursor = keys.AfterID
			}
			require.ElementsMatch(t, want, selected)
			return
		}
		keys, e := repo.SweepKeys(ctx, scope, after, limit)
		require.NoError(t, e)
		eligible, e := repo.EligibleSweepKeys(ctx, scope.Source, keys.IDs, filter)
		require.NoError(t, e)
		got, selected, e := repo.SweepCandidates(ctx, scope, after, limit, filter)
		require.NoError(t, e)
		require.Equal(t, keys, got)
		require.ElementsMatch(t, eligible, selected)
	}
	compare("", 2, Filter{Unenriched: true, Severity: SeverityHigh})
	page, err := repo.SweepKeys(ctx, scope, "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "-a", prefix + "-b"}, page.IDs)
	require.Equal(t, prefix+"-b", page.AfterID)
	require.False(t, page.Done)
	eligible, err := repo.EligibleSweepKeys(ctx, prefix, page.IDs, Filter{Unenriched: true, Severity: SeverityHigh})
	require.NoError(t, err)
	require.ElementsMatch(t, page.IDs, eligible)
	// Hydration sees current rows, but neither their sort keys nor their count
	// are used to infer progress/EOF for this already-selected page.
	require.NoError(t, ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE id=? AND source=? SETTINGS mutations_sync=1", prefix+"-a", prefix))
	write("-b", prefix, "critical", now.Add(2*time.Second), true)
	write("-b", prefix, "low", now.Add(-time.Second), false)
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: prefix + "-b", Score: 72, ScoreBand: "high", EnrichedAt: now}}))
	got, err := repo.BySourceIDs(ctx, prefix, page.IDs)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, SeverityCritical, got[0].Severity)
	require.True(t, got[0].Resolved())
	require.Equal(t, uint8(72), got[0].Score)
	eligible, err = repo.EligibleSweepKeys(ctx, prefix, page.IDs, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Empty(t, eligible)
	compare("", 2, Filter{Unenriched: true, Severity: SeverityCritical})
	write("-c", prefix, "critical", now.Add(2*time.Second), false)
	write("-d", prefix, "critical", now.Add(2*time.Second), false)
	next, err := repo.SweepKeys(ctx, scope, page.AfterID, 2)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "-c"}, next.IDs)
	require.True(t, next.Done)
	got, err = repo.BySourceIDs(ctx, prefix, next.IDs)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.False(t, got[0].Resolved())
	eligible, err = repo.EligibleSweepKeys(ctx, prefix, next.IDs, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Equal(t, next.IDs, eligible)
	compare(page.AfterID, 2, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: prefix + "-c", Score: 0, ScoreBand: "monitor", EnrichedAt: now.Add(3 * time.Second)}}))
	eligible, err = repo.EligibleSweepKeys(ctx, prefix, next.IDs, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Empty(t, eligible, "a measured zero is not never-enriched")
	compare(page.AfterID, 2, Filter{Unenriched: true, Severity: SeverityCritical})
	eligible, err = repo.EligibleSweepKeys(ctx, prefix, next.IDs, Filter{EnrichedBefore: now.Add(2 * time.Second)})
	require.NoError(t, err)
	require.Empty(t, eligible)
	eligible, err = repo.EligibleSweepKeys(ctx, prefix, next.IDs, Filter{EnrichedBefore: now.Add(3 * time.Second)})
	require.NoError(t, err)
	require.Equal(t, next.IDs, eligible)
	compare(page.AfterID, 2, Filter{EnrichedBefore: now.Add(2 * time.Second)})
	compare(page.AfterID, 2, Filter{EnrichedBefore: now.Add(3*time.Second + 500*time.Microsecond)})
	// Exactly full final pages terminate on an explicit empty read.
	last, err := repo.SweepKeys(ctx, scope, page.AfterID, 1)
	require.NoError(t, err)
	require.False(t, last.Done)
	end, err := repo.SweepKeys(ctx, scope, last.AfterID, 1)
	require.NoError(t, err)
	require.True(t, end.Done)
	require.Empty(t, end.IDs)
	compare(page.AfterID, 1, Filter{EnrichedBefore: now.Add(3 * time.Second)})
	compare(last.AfterID, 1, Filter{EnrichedBefore: now.Add(3 * time.Second)})
	_, _, err = repo.SweepCandidates(ctx, scope, "", 8193, Filter{EnrichedBefore: now})
	require.Error(t, err)
	_, _, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{})
	require.Error(t, err)
	_, err = repo.SweepKeys(ctx, scope, "", 1025)
	require.Error(t, err)
}
