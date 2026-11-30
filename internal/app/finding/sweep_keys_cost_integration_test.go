//go:build integration

package finding

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Read-only probe of the retained uniform twenty-million-row fixture. It
// measures the actual production methods, including bounded eligibility and
// hydration, rather than timing an immutable-key SELECT alone.
func TestDenseSweepKeyAndHydrationCost(t *testing.T) {
	if os.Getenv("PERF_DENSE_SWEEP_KEYS") != "1" {
		t.Skip("manual dense fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)
	var samples []map[string]any
	t.Cleanup(func() {
		data, e := json.MarshalIndent(samples, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(os.Getenv("PERF_DENSE_SWEEP_DIR"), "samples.json"), data, 0600))
	})
	for _, start := range []int{0, 10_000_000, 19_990_000} {
		scope := SweepRange{Source: "cspm", ThroughID: "rollup-finding-19999999"}
		after := ""
		if start > 0 {
			after = fmt.Sprintf("rollup-finding-%08d", start-1)
		}
		tag := fmt.Sprintf("dense-sweep-keys-%d", start)
		callctx := ch.WithQuerySettings(ctx, map[string]any{"log_comment": tag})
		begun := time.Now()
		page, e := repo.SweepKeys(callctx, scope, after, 1024)
		elapsed := time.Since(begun)
		samples = append(samples, map[string]any{"operation": "keys", "start": start, "tag": tag, "elapsed_ns": elapsed.Nanoseconds(), "rows": len(page.IDs), "error": fmt.Sprint(e)})
		require.NoError(t, e)
		require.Len(t, page.IDs, 1024)
		for i, id := range page.IDs {
			require.Equal(t, fmt.Sprintf("rollup-finding-%08d", start+i), id)
		}
		tag = fmt.Sprintf("dense-sweep-eligible-%d", start)
		callctx = ch.WithQuerySettings(ctx, map[string]any{"log_comment": tag})
		begun = time.Now()
		eligible, e := repo.EligibleSweepKeys(callctx, scope.Source, page.IDs, Filter{EnrichedBefore: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)})
		elapsed = time.Since(begun)
		samples = append(samples, map[string]any{"operation": "eligibility", "start": start, "tag": tag, "elapsed_ns": elapsed.Nanoseconds(), "rows": len(eligible), "error": fmt.Sprint(e)})
		require.NoError(t, e)
		require.ElementsMatch(t, page.IDs, eligible)
		tag = fmt.Sprintf("dense-sweep-combined-%d", start)
		callctx = ch.WithQuerySettings(ctx, map[string]any{"log_comment": tag})
		begun = time.Now()
		combined, combinedEligible, e := repo.SweepCandidates(callctx, scope, after, 1024, Filter{EnrichedBefore: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)})
		elapsed = time.Since(begun)
		samples = append(samples, map[string]any{"operation": "combined", "start": start, "tag": tag, "elapsed_ns": elapsed.Nanoseconds(), "rows": len(combined.IDs), "error": fmt.Sprint(e)})
		require.NoError(t, e)
		require.Equal(t, page, combined)
		require.ElementsMatch(t, eligible, combinedEligible)
		for _, stride := range []int{1, 64} {
			ids := make([]string, 128)
			for i := range ids {
				ids[i] = fmt.Sprintf("rollup-finding-%08d", start+i*stride)
			}
			tag = fmt.Sprintf("dense-sweep-hydrate-%d-%d", start, stride)
			callctx = ch.WithQuerySettings(ctx, map[string]any{"log_comment": tag})
			begun = time.Now()
			rows, e := repo.BySourceIDs(callctx, scope.Source, ids)
			elapsed = time.Since(begun)
			samples = append(samples, map[string]any{"operation": "hydrate", "start": start, "stride": stride, "tag": tag, "elapsed_ns": elapsed.Nanoseconds(), "rows": len(rows), "error": fmt.Sprint(e)})
			require.NoError(t, e)
			require.Len(t, rows, len(ids))
			got := map[string]Finding{}
			for _, f := range rows {
				got[f.ID] = f
				require.Equal(t, uint8(40), f.Score)
				require.Equal(t, SeverityHigh, f.Severity)
			}
			for _, id := range ids {
				require.Contains(t, got, id)
			}
		}
	}
}
