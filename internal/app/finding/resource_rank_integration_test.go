//go:build integration

package finding

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The ranking's signals and the worst finding come from the current
// enrichment of the open findings only; a resolved KEV leaves neither the
// ranking's KEV filter nor the row's why.
func TestCHRepo_RankResourcesAndTopFinding(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	base := time.Now().Truncate(time.Second)
	tick := 0
	repo := NewCHRepo(ch, WithClock(func() time.Time {
		tick++
		return base.Add(time.Duration(tick) * time.Second)
	}))

	p := "rank-" + time.Now().Format("150405.000000") + "-"
	kevRes, wideRes := p+"kev-res", p+"wide-res"
	now := time.Now().Truncate(time.Second)
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id IN (?, ?)", kevRes, wideRes)
	})
	f := func(id, res, check string) Finding {
		return Finding{ID: p + id, Source: "supply_chain", Type: "cve", Severity: SeverityHigh, Title: "title " + id,
			ResourceID: res, CheckID: check, DetectedAt: now}
	}
	require.NoError(t, repo.Upsert(ctx, []Finding{
		f("k1", kevRes, "CVE-2025-0001"),
		f("w1", wideRes, "CVE-2025-0002"), f("w2", wideRes, "CVE-2025-0003"), f("w3", wideRes, "CVE-2025-0003"),
		f("fixed", wideRes, "CVE-2025-0009"),
	}))
	require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{
		{ID: p + "k1", Score: 97, ScoreBand: "critical", KnownExploited: true, MustFixClass: "must_fix", MustFixReason: "KEV · blast 3", EnrichedAt: now},
		{ID: p + "w1", Score: 70, ScoreBand: "high", EnrichedAt: now},
		{ID: p + "w2", Score: 60, ScoreBand: "medium", EnrichedAt: now},
		{ID: p + "w3", Score: 55, ScoreBand: "medium", EnrichedAt: now},
		{ID: p + "fixed", Score: 99, ScoreBand: "critical", KnownExploited: true, EnrichedAt: now},
	}))
	fixed := f("fixed", wideRes, "CVE-2025-0009")
	fixed.ResolvedAt = now.Add(time.Minute)
	require.NoError(t, repo.Upsert(ctx, []Finding{fixed}))

	ranked, err := repo.RankResources(ctx, RankSelect{KEV: true, Limit: 100000})
	require.NoError(t, err)
	got := map[string]RankedResource{}
	for _, rr := range ranked {
		got[rr.ResourceID] = rr
	}
	require.Contains(t, got, kevRes)
	require.NotContains(t, got, wideRes, "a resolved KEV does not put its resource in the KEV selection")
	require.True(t, got[kevRes].MustFix)

	byCount, err := repo.RankResources(ctx, RankSelect{ByCount: true, MinScore: 50, Limit: 100000})
	require.NoError(t, err)
	pos := map[string]int{}
	for i, rr := range byCount {
		pos[rr.ResourceID] = i
	}
	require.Less(t, pos[wideRes], pos[kevRes], "three open findings rank above one")
	band, err := repo.RankResources(ctx, RankSelect{Band: "high", Limit: 100000})
	require.NoError(t, err)
	var ids []string
	for _, rr := range band {
		ids = append(ids, rr.ResourceID)
	}
	require.Contains(t, ids, wideRes, "the worst open finding of wide-res is high")
	require.NotContains(t, ids, kevRes)

	top, err := repo.TopFindingByResource(ctx, []string{kevRes, wideRes, p + "nothing"})
	require.NoError(t, err)
	require.Len(t, top, 2, "a resource without an open finding is absent")
	k := top[kevRes]
	require.Equal(t, p+"k1", k.FindingID)
	require.Equal(t, "CVE-2025-0001", k.CheckID)
	require.EqualValues(t, 97, k.Score)
	require.True(t, k.KEV)
	require.Equal(t, "must_fix", k.MustFixClass)
	require.Equal(t, "KEV · blast 3", k.MustFixReason)
	w := top[wideRes]
	require.Equal(t, p+"w1", w.FindingID, "the worst open finding, not the resolved 99")
	require.False(t, w.AnyKEV)
	require.Equal(t, 2, w.Issues, "three findings, two CVEs")
	require.ElementsMatch(t, []string{"CVE-2025-0002", "CVE-2025-0003"}, w.IssueKeys)
	require.False(t, w.IssuesCapped)
}
