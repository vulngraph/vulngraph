//go:build integration

package finding

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestOverviewCombinedFiltersAndCursors(t *testing.T) {
	ctx := t.Context()
	ch, prefix, base := isolatedFindingVersions(t, "combined-")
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

	// Provider finding IDs can survive a move, a check reclassification and
	// removal of their CVE tag. Keep the physical versions unmerged above.
	moved := Finding{ID: prefix + "moved", Source: prefix + "provider", ResourceID: prefix + "old", CheckID: "CVE-2099-1111", Metadata: map[string]string{"cve": "CVE-2099-2222"}, Severity: SeverityHigh, DetectedAt: base}
	require.NoError(t, repo.Upsert(ctx, []Finding{moved}))
	version = version.Add(time.Second)
	moved.ResourceID = prefix + "new"
	moved.CheckID = "CVE-2099-3333"
	moved.Metadata = nil
	require.NoError(t, repo.Upsert(ctx, []Finding{moved}))
	for name, f := range map[string]Filter{
		"old-host":           {ResourceID: prefix + "old"},
		"old-check":          {CheckID: "CVE-2099-1111"},
		"old-cve-from-check": {CVEIn: []string{"cve-2099-1111"}},
		"cleared-cve-tag":    {CVEIn: []string{"cve-2099-2222"}, SortByScore: true},
	} {
		t.Run(name, func(t *testing.T) {
			f.Source = moved.Source
			got, err := repo.List(ctx, f)
			require.NoError(t, err)
			require.Empty(t, got, "historical match returned a hydrated row on %q", moved.ResourceID)
		})
	}
	got, err := repo.List(ctx, Filter{ResourceID: moved.ResourceID, CheckID: moved.CheckID, CVEIn: []string{"cve-2099-3333"}})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, moved.ID, got[0].ID)
	version = version.Add(time.Second)
	moved.CheckID = ""
	moved.Metadata = map[string]string{"cve": "CVE-2099-4444"}
	require.NoError(t, repo.Upsert(ctx, []Finding{moved}))
	got, err = repo.List(ctx, Filter{CheckID: "CVE-2099-3333"})
	require.NoError(t, err)
	require.Empty(t, got, "a cleared check must leave its former list")
	got, err = repo.List(ctx, Filter{CVEIn: []string{"cve-2099-4444"}})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, moved.ID, got[0].ID)

	// Global selection sees the newer observation from the second source.
	// Specifying Source retains the original per-source selection contract.
	version = version.Add(time.Second)
	previousSource, previousHost := moved.Source, moved.ResourceID
	moved.Source = prefix + "other-provider"
	moved.ResourceID = prefix + "other-host"
	require.NoError(t, repo.Upsert(ctx, []Finding{moved}))
	got, err = repo.List(ctx, Filter{ResourceID: previousHost})
	require.NoError(t, err)
	require.Empty(t, got)
	got, err = repo.List(ctx, Filter{Source: previousSource, ResourceID: previousHost})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, moved.ID, got[0].ID)

}

func TestRetirementUsesCurrentResource(t *testing.T) {
	ctx := t.Context()
	ch, prefix, base := isolatedFindingVersions(t, "retirement-")
	version := base
	repo := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	oldResource, newResource := prefix+"old", prefix+"new"
	moved := Finding{ID: prefix + "moves", Source: "cspm", Type: "exposure", CheckID: "check", ResourceID: oldResource, Severity: SeverityHigh, DetectedAt: base}
	stayed := moved
	stayed.ID = prefix + "stays"
	require.NoError(t, repo.Upsert(ctx, []Finding{moved, stayed}))
	version = version.Add(time.Second)
	moved.ResourceID = newResource
	require.NoError(t, repo.Upsert(ctx, []Finding{moved}))
	old, err := repo.ByResourceIDs(ctx, []string{oldResource})
	require.NoError(t, err)
	var oldIDs []string
	for _, f := range old {
		oldIDs = append(oldIDs, f.ID)
	}
	assert.ElementsMatch(t, []string{stayed.ID}, oldIDs)
	newRows, err := repo.ByResourceIDs(ctx, []string{newResource})
	require.NoError(t, err)
	require.Len(t, newRows, 1)
	require.Equal(t, moved.ID, newRows[0].ID)
	require.Equal(t, newResource, newRows[0].ResourceID)
	candidates, err := repo.ResolutionCandidatesByResourceIDs(ctx, []string{oldResource})
	require.NoError(t, err)
	var candidateIDs []string
	for _, f := range candidates {
		candidateIDs = append(candidateIDs, f.ID)
	}
	assert.ElementsMatch(t, []string{stayed.ID}, candidateIDs)
	version = version.Add(time.Second)
	// An earlier caller may still hold A's row when the final read sees B.
	obsolete := moved
	obsolete.ResourceID = oldResource
	require.NoError(t, NewService(repo).Resolve(ctx, []Finding{obsolete}, ReasonResourceGone))
	currentBeforeRetirement, err := repo.Get(ctx, moved.ID)
	require.NoError(t, err)
	require.False(t, currentBeforeRetirement.Resolved())
	count, err := NewService(repo).ResolveGoneByResourceIDs(ctx, []string{oldResource})
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	current, err := repo.Get(ctx, moved.ID)
	require.NoError(t, err)
	assert.Equal(t, newResource, current.ResourceID)
	assert.False(t, current.Resolved())
	retired, err := repo.Get(ctx, stayed.ID)
	require.NoError(t, err)
	require.True(t, retired.Resolved())
}

func isolatedFindingVersions(t *testing.T, label string) (*db.CH, string, time.Time) {
	t.Helper()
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
	prefix := label + uuid.NewString() + "-"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, admin.Exec(ctx, "SYSTEM START MERGES findings"))
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, admin.Exec(ctx, "DELETE FROM "+table+" WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
	})
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES findings"))
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	return ch, prefix, base
}
