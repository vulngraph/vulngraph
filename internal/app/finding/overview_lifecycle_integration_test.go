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

// Use an isolated database: unfiltered Summary deliberately counts every source.
// Distinct source/id identities share one enrichment ID and one List identity.
func TestOverviewLatestLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	adminDSN := os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires isolated migrated ClickHouse and merge-test admin")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, adminDSN, 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	for _, table := range []string{"findings", "finding_enrichment"} {
		require.NoError(t, admin.Exec(ctx, "SELECT throwIf(count() != 0, 'isolated table must be empty') FROM "+table))
		require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+table))
	}
	prefix := "overview-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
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
		f := Finding{ID: prefix + key, Source: source, Severity: severity,
			Type: "misconfiguration", ResourceID: prefix + "resource", DetectedAt: base}
		if resolved {
			f.ResolvedAt = version
		}
		// Each write is stamped at its own offset, as if by another process: one
		// repo never stamps behind its own last write (version).
		at := version
		require.NoError(t, NewCHRepo(ch, WithClock(func() time.Time { return at })).Upsert(ctx, []Finding{f}))
	}
	enrich := func(key string, score uint8, band, owner, ownerSource, env string, offset int) {
		t.Helper()
		require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: prefix + key, Score: score,
			ScoreBand: band, OwnerTeam: owner, OwnerSource: ownerSource, Environment: env,
			EnrichedAt: base.Add(time.Duration(offset) * time.Second)}}))
	}
	write("shared", "alpha", SeverityLow, 0, false)
	write("shared", "beta", SeverityCritical, 1, false)
	write("active", "alpha", SeverityHigh, 0, false)
	write("missing", "alpha", SeverityMedium, 0, false)
	write("cleared", "alpha", SeverityLow, 0, false)
	write("resolved", "alpha", SeverityHigh, 2, true)
	write("resolved", "alpha", SeverityCritical, 1, false) // late older observation
	write("reopened", "beta", SeverityHigh, 0, true)
	write("reopened", "beta", SeverityHigh, 2, false)
	enrich("shared", 70, "page", "app", "tag", "prod", 2)
	enrich("active", 40, "monitor", "", "none", "unknown", 2)
	enrich("cleared", 90, "page", "stale", "tag", "prod", 0)
	enrich("cleared", 0, "", "", "", "", 2)
	enrich("cleared", 99, "page", "stale", "tag", "prod", 1) // late older score
	enrich("resolved", 95, "page", "app", "tag", "prod", 2)
	enrich("reopened", 80, "page", "infra", "tag", "staging", 2)
	enrich("orphan", 100, "page", "orphan", "tag", "prod", 2)
	want := Summary{Total: 6, BySeverity: map[Severity]int{SeverityLow: 2, SeverityHigh: 2, SeverityMedium: 1, SeverityCritical: 1},
		ByBand: map[string]int{"page": 3, "monitor": 1}, ByOwner: map[string]int{"app": 2, OwnerUnowned: 1, "": 2, "infra": 1},
		ByEnvironment: map[string]int{"prod": 2, "unknown": 1, "": 2, "staging": 1}}
	assertReads := func() {
		t.Helper()
		got, err := repo.Summary(ctx, Filter{})
		require.NoError(t, err)
		require.Equal(t, want, got)
		alpha, err := repo.Summary(ctx, Filter{Source: "alpha"})
		require.NoError(t, err)
		require.Equal(t, Summary{Total: 4, BySeverity: map[Severity]int{SeverityLow: 2, SeverityHigh: 1, SeverityMedium: 1},
			ByBand: map[string]int{"page": 1, "monitor": 1}, ByOwner: map[string]int{"app": 1, OwnerUnowned: 1, "": 2},
			ByEnvironment: map[string]int{"prod": 1, "unknown": 1, "": 2}}, alpha)
		beta, err := repo.Summary(ctx, Filter{Source: "beta"})
		require.NoError(t, err)
		require.Equal(t, 2, beta.Total)
		require.Equal(t, map[Severity]int{SeverityCritical: 1, SeverityHigh: 1}, beta.BySeverity)
		require.Equal(t, map[string]int{"page": 2}, beta.ByBand)
		var all []Finding
		filter := Filter{SortByScore: true, Limit: 2}
		for range 4 {
			page, err := repo.List(ctx, filter)
			require.NoError(t, err)
			all = append(all, page...)
			if len(page) < filter.Limit {
				break
			}
			filter.Cursor = EncodeCursor(page[len(page)-1], true)
		}
		require.Len(t, all, 5, "List keeps its existing global ID collapse")
		for i, key := range []string{"reopened", "shared", "active", "missing", "cleared"} {
			require.Equal(t, prefix+key, all[i].ID)
		}
		require.Equal(t, "beta", all[1].Source)
		require.Equal(t, SeverityCritical, all[1].Severity)
		require.Zero(t, all[4].Score)
		require.Empty(t, all[4].OwnerTeam)
		for _, f := range []Filter{
			{Severity: SeverityCritical, SortByScore: true, Limit: 1},
			{MinScore: 50, Owner: "app", Environment: "prod", SortByScore: true, Limit: 1},
		} {
			page, err := repo.List(ctx, f)
			require.NoError(t, err)
			require.Len(t, page, 1)
			require.Equal(t, prefix+"shared", page[0].ID)
		}
		resolved, err := repo.List(ctx, Filter{IncludeResolved: true, SortByScore: true, Limit: 1})
		require.NoError(t, err)
		require.Len(t, resolved, 1)
		require.Equal(t, prefix+"resolved", resolved[0].ID)
	}
	assertReads()
	for _, table := range []string{"findings", "finding_enrichment"} {
		require.NoError(t, admin.Exec(ctx, "SYSTEM START MERGES "+table))
		require.NoError(t, admin.Exec(ctx, "OPTIMIZE TABLE "+table+" FINAL"))
	}
	assertReads()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = repo.Summary(canceled, Filter{})
	require.ErrorIs(t, err, context.Canceled)
}
