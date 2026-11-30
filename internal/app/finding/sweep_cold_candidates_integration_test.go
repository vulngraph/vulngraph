//go:build integration

package finding

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func TestColdSweepCandidatesKeepLatestStateAndSeekProgress(t *testing.T) {
	dsn, adminDSN := os.Getenv("TEST_CLICKHOUSE_URL"), os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires isolated migrated ClickHouse and merge-test admin")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, adminDSN, 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	for _, table := range []string{"findings", "finding_enrichment"} {
		require.NoError(t, admin.Exec(ctx, "SELECT throwIf(count()!=0,'isolated table must be empty') FROM "+table))
		require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+table))
	}
	prefix := "cold-candidates-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES "+table))
			require.NoError(t, admin.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
	})
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	version := base
	repo := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	write := func(key, source string, severity Severity, offset int, resolved bool) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		f := Finding{ID: prefix + key, Source: source, Severity: severity, DetectedAt: base}
		if resolved {
			f.ResolvedAt = version
		}
		require.NoError(t, repo.Upsert(ctx, []Finding{f}))
	}
	for _, key := range []string{"a", "c", "f", "g", "h", "j"} {
		write(key, prefix, SeverityCritical, 0, key == "f")
	}
	for _, key := range []string{"b", "d", "e", "i"} {
		write(key, prefix, SeverityHigh, 0, false)
	}
	write("c", prefix, SeverityHigh, 1, false)
	write("d", prefix, SeverityCritical, 1, false)
	write("e", prefix+"other", SeverityCritical, 2, false)
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{
		{ID: prefix + "g", Score: 0, EnrichedAt: base},
		{ID: prefix + "h", Score: 40, EnrichedAt: base},
	}))
	scope := SweepRange{Source: prefix, ThroughID: prefix + "i"}
	filter := Filter{Unenriched: true, Severity: SeverityCritical}
	page, eligible, err := repo.SweepCandidates(ctx, scope, "", 2, filter)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "a", prefix + "c"}, page.IDs)
	require.Equal(t, []string{prefix + "a"}, eligible, "old critical c is currently high")
	require.Equal(t, prefix+"c", page.AfterID)
	require.False(t, page.Done)
	// A severity change behind the captured seek key belongs to the next pass.
	write("b", prefix, SeverityCritical, 3, false)
	page, eligible, err = repo.SweepCandidates(ctx, scope, page.AfterID, 2, filter)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "d", prefix + "f"}, page.IDs)
	require.Equal(t, []string{prefix + "d"}, eligible, "resolved f advances progress without admission")
	require.False(t, page.Done)
	page, eligible, err = repo.SweepCandidates(ctx, scope, page.AfterID, 2, filter)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "g", prefix + "h"}, page.IDs)
	require.Empty(t, eligible, "both positive and measured zero scores have enrichment")
	require.False(t, page.Done, "an exactly full final page requires an EOF read")
	page, eligible, err = repo.SweepCandidates(ctx, scope, page.AfterID, 2, filter)
	require.NoError(t, err)
	require.True(t, page.Done)
	require.Empty(t, page.IDs, "other-source and above-bound matches cannot extend the pass")
	require.Empty(t, eligible)
	page, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, filter)
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "a", prefix + "b"}, page.IDs)
	require.Equal(t, page.IDs, eligible, "the next pass sees the late severity change")
}
