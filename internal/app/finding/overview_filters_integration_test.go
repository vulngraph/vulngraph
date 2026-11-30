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

func TestOverviewCombinedFiltersAndCursors(t *testing.T) {
	dsn, adminDSN := os.Getenv("TEST_CLICKHOUSE_URL"), os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires isolated migrated ClickHouse and cleanup admin")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, adminDSN, 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	prefix := "combined-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, admin.Exec(ctx, "SYSTEM START MERGES "+table))
			require.NoError(t, admin.Exec(ctx, "DELETE FROM "+table+" WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
	})
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	version := base
	repo := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	rows := make([]Finding, 7)
	for i, key := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		rows[i] = Finding{ID: prefix + key, Source: prefix + "source", ResourceID: prefix + "resource", CheckID: "CVE-2026-0001", Severity: SeverityHigh, DetectedAt: base}
	}
	rows[3].ResourceID = prefix + "other"
	rows[4].CheckID = "other"
	rows[5].Source = prefix + "other"
	require.NoError(t, repo.Upsert(ctx, rows))
	for i := range 6 {
		score := uint8(70)
		if i == 1 {
			score = 60
		}
		owner := "team"
		if i == 2 {
			owner = "other"
		}
		require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: rows[i].ID, Score: score, OwnerTeam: owner, OwnerSource: "tag", Environment: "prod", SafetyClass: "safe", MustFixClass: "must_fix", EnrichedAt: base.Add(time.Duration(i+1) * 100 * time.Millisecond)}}))
	}
	filter := Filter{Source: prefix + "source", ResourceID: prefix + "resource", CheckID: "CVE-2026-0001", CVEIn: []string{"cve-2026-0001"}, Severity: SeverityHigh, Owner: "team", Environment: "prod", MinScore: 50, SafeOnly: true, MustFixOnly: true, DetectedAfter: base.Add(-time.Second), DetectedBefore: base.Add(time.Second), SortByScore: true, Limit: 1}
	page, err := repo.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[0].ID, page[0].ID)
	filter.Cursor = EncodeCursor(page[0], true)
	page, err = repo.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[1].ID, page[0].ID)
	filter.Cursor = EncodeCursor(page[0], true)
	page, err = repo.List(ctx, filter)
	require.NoError(t, err)
	require.Empty(t, page)
	filter.Cursor = ""
	filter.SortByScore = false
	page, err = repo.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[1].ID, page[0].ID)
	filter.Cursor = EncodeCursor(page[0], false)
	page, err = repo.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[0].ID, page[0].ID)
	filter.Cursor = ""
	filter.OldestFirst = true
	page, err = repo.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[0].ID, page[0].ID)
	filter.OldestFirst = false
	filter.StaleFirst = true
	filter.EnrichedBefore = base.Add(200 * time.Millisecond)
	keys, err := repo.EnrichmentCandidates(ctx, filter)
	require.NoError(t, err)
	require.Equal(t, []string{rows[0].ID}, keys.IDs)
	filter.Cursor = keys.Cursor
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: rows[0].ID, Score: 70, OwnerTeam: "team", OwnerSource: "tag", Environment: "prod", SafetyClass: "safe", MustFixClass: "must_fix", EnrichedAt: base.Add(500 * time.Millisecond)}}))
	keys, err = repo.EnrichmentCandidates(ctx, filter)
	require.NoError(t, err)
	require.Equal(t, []string{rows[1].ID}, keys.IDs)
	version = base.Add(time.Second)
	rows[1].ResolvedAt = version
	require.NoError(t, repo.Upsert(ctx, []Finding{rows[1]}))
	keys, err = repo.EnrichmentCandidates(ctx, filter)
	require.NoError(t, err)
	require.Empty(t, keys.IDs)
	page, err = repo.List(ctx, Filter{Source: prefix + "source", ResourceID: prefix + "resource", CheckID: "CVE-2026-0001", Unenriched: true, Limit: 10})
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, rows[6].ID, page[0].ID)
}
