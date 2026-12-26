//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func TestSweepCandidatesWideKeysKeepPrefixAndEOF(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	prefix := "wide-sweep-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, ch.Exec(cleanup, "DELETE FROM findings WHERE source=? SETTINGS mutations_sync=1", prefix))
	})
	repo := NewCHRepo(ch)
	now := time.Now().UTC().Truncate(time.Millisecond)
	const rows, keyBytes = 1500, 900
	findings := make([]Finding, rows)
	for i := range findings {
		id := fmt.Sprintf("%s%04d-", prefix, i)
		id += strings.Repeat("x", keyBytes-len(id))
		findings[i] = Finding{ID: id, Source: prefix, Severity: SeverityCritical, DetectedAt: now}
		if i%3 == 0 {
			findings[i].ResolvedAt = now
		}
	}
	require.NoError(t, repo.Upsert(ctx, findings))
	scope := SweepRange{Source: prefix, ThroughID: findings[len(findings)-1].ID}
	filter := Filter{Unenriched: true, Severity: SeverityCritical}
	page, eligible, err := repo.SweepCandidates(ctx, scope, "", 8192, filter)
	require.NoError(t, err)
	const prefixRows = (1 << 20) / keyBytes
	require.Len(t, page.IDs, prefixRows)
	require.False(t, page.Done, "a clipped query with fewer than8192 raw rows is not EOF")
	require.Equal(t, findings[prefixRows-1].ID, page.AfterID)
	require.Equal(t, findings[0].ID, page.IDs[0], "resolved rows still advance the raw cursor")
	second, eligibleSecond, err := repo.SweepCandidates(ctx, scope, page.AfterID, 8192, filter)
	require.NoError(t, err)
	require.True(t, second.Done)
	require.Len(t, second.IDs, rows-prefixRows)
	require.Equal(t, findings[rows-1].ID, second.AfterID)
	all := append(page.IDs, second.IDs...)
	var wantEligible []string
	for i, f := range findings {
		require.Equal(t, f.ID, all[i], "restart after the retained prefix must not skip or repeat")
		if i%3 != 0 {
			wantEligible = append(wantEligible, f.ID)
		}
	}
	require.Equal(t, wantEligible, append(eligible, eligibleSecond...))
	// Drift uses the same identifier ceiling even when none of the rows has
	// enrichment yet. Empty eligibility must not become false EOF.
	drift, checks, err := repo.EnrichmentCheckPage(ctx, scope, "", 8192, now, nil, nil)
	require.NoError(t, err)
	require.Equal(t, page, drift)
	require.Empty(t, checks)
	drift, checks, err = repo.EnrichmentCheckPage(ctx, scope, drift.AfterID, 8192, now, nil, nil)
	require.NoError(t, err)
	require.Equal(t, second, drift)
	require.Empty(t, checks)
	// A single key that cannot fit must fail explicitly, without a misleading
	// empty complete page. The driver has already decoded that row at this point.
	oversized := prefix + "z" + strings.Repeat("x", 1<<20)
	require.NoError(t, repo.Upsert(ctx, []Finding{{ID: oversized, Source: prefix, Severity: SeverityCritical, DetectedAt: now}}))
	// Keep the seek bound short so the test reaches row decoding instead of
	// being refused by ClickHouse's query-text limit during parameter binding.
	scope.ThroughID = prefix + "zz"
	bad, _, err := repo.SweepCandidates(ctx, scope, second.AfterID, 8192, filter)
	require.ErrorContains(t, err, "candidate ID exceeds byte limit")
	require.Empty(t, bad.IDs)
	require.False(t, bad.Done)
}
