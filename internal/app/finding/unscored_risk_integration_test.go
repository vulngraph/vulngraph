//go:build integration

package finding

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// A finding with no finding_enrichment row counts as unscored in every rollup
// the asset list reads: the single-asset rollup, the riskiest list and the
// ranking. One enriched finding beside it is scored.
func TestCHRepo_FindingWithoutEnrichmentIsUnscored(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	p := "unscored-" + time.Now().Format("150405.000000") + "-"
	bare, mixed := p+"bare", p+"mixed"
	now := time.Now().Truncate(time.Second)
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id IN (?, ?)", bare, mixed)
	})
	f := func(id, res string) Finding {
		return Finding{ID: p + id, Source: "cspm", Type: "misconfiguration", Severity: SeverityMedium, Title: "title " + id,
			ResourceID: res, CheckID: "check-" + id, DetectedAt: now}
	}
	require.NoError(t, repo.Upsert(ctx, []Finding{f("b1", bare), f("m1", mixed), f("m2", mixed)}))
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: p + "m1", Score: 40, ScoreBand: "pipeline", EnrichedAt: now}}))

	byID, err := repo.RiskByResource(ctx, []string{bare, mixed})
	require.NoError(t, err)
	require.Equal(t, Risk{Count: 1, Unscored: 1}, byID[bare])
	require.Equal(t, 2, byID[mixed].Count)
	require.Equal(t, 1, byID[mixed].Unscored)

	ranked, err := repo.RankResources(ctx, RankSelect{Limit: 100000})
	require.NoError(t, err)
	rank := map[string]RankedResource{}
	for _, rr := range ranked {
		rank[rr.ResourceID] = rr
	}
	require.Equal(t, 1, rank[bare].Unscored, "an unmatched join row is unscored in the ranking")
	require.Equal(t, 1, rank[mixed].Unscored)

	riskiest, err := repo.RiskiestResources(ctx, 100000)
	require.NoError(t, err)
	top := map[string]ResourceRisk{}
	for _, rr := range riskiest {
		top[rr.ResourceID] = rr
	}
	require.Equal(t, 1, top[bare].Unscored)
	require.Equal(t, 1, top[mixed].Unscored)
}
