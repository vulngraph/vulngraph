//go:build integration

package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
)

// This is a scoring/storage component control. It deliberately excludes River,
// graph-derived sources, cache, alerts and cold-backlog admission. It must not
// be presented as complete enrichment or estate throughput.
func TestEnrichmentBatchStorageCosts(t *testing.T) {
	if os.Getenv("PERF_ENRICH_BATCH") != "1" {
		t.Skip("manual component control")
	}
	out := os.Getenv("PERF_ENRICH_BATCH_DIR")
	require.NotEmpty(t, out)
	ctx := context.Background()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 10)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	findings := finding.NewService(finding.NewCHRepo(ch))
	svc := NewService(findings, NewSignalCHRepo(ch), []Source{BaseSeverity{}, KEV{}, ExposureType{}})
	type sample struct {
		Variant string        `json:"variant"`
		Repeat  int           `json:"repeat"`
		Prefix  string        `json:"prefix"`
		Elapsed time.Duration `json:"elapsed_ns"`
		Alloc   uint64        `json:"allocated_bytes"`
		Exact   bool          `json:"exact"`
	}
	var samples []sample
	t.Cleanup(func() {
		b, err := json.MarshalIndent(samples, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(out, "samples.json"), append(b, '\n'), 0600))
	})
	for repeat := range 3 {
		order := []string{"single", "batch"}
		if repeat%2 != 0 {
			order = []string{"batch", "single"}
		}
		for _, variant := range order {
			prefix := fmt.Sprintf("batch-control-%d-%s-%d-", time.Now().UnixNano(), variant, repeat)
			sampleCtx := ch.WithQuerySettings(ctx, map[string]any{"log_comment": prefix})
			rows := make([]finding.Finding, 2048)
			for i := range rows {
				rows[i] = finding.Finding{ID: fmt.Sprintf("%s%d", prefix, i), Source: "cspm", Type: "misconfiguration", Severity: finding.SeverityHigh, ResourceID: fmt.Sprintf("resource-%d", i/20)}
			}
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			started := time.Now()
			var wg sync.WaitGroup
			failures := make(chan error, 10)
			// Equal ten-worker concurrency; the batch variant amortizes writes over
			// bounded work units without changing the per-finding scoring algorithm.
			wg.Add(10)
			for worker := range 10 {
				go func() {
					defer wg.Done()
					if variant == "single" {
						for i := worker; i < len(rows); i += 10 {
							if _, err := svc.Enrich(sampleCtx, rows[i]); err != nil {
								failures <- err
								return
							}
						}
						return
					}
					for start := worker * MaxBatchFindings; start < len(rows); start += 10 * MaxBatchFindings {
						if _, err := svc.EnrichBatch(sampleCtx, rows[start:min(start+MaxBatchFindings, len(rows))]); err != nil {
							failures <- err
							return
						}
					}
				}()
			}
			wg.Wait()
			close(failures)
			elapsed := time.Since(started)
			runtime.ReadMemStats(&after)
			samples = append(samples, sample{Variant: variant, Repeat: repeat, Prefix: prefix, Elapsed: elapsed, Alloc: after.TotalAlloc - before.TotalAlloc})
			for err := range failures {
				require.NoError(t, err)
			}
			// Literal scoring oracle: a high misconfiguration has only base severity30.
			// Verify both independent durable outputs, not just returned Score values.
			for _, table := range []string{"finding_enrichment", "signals"} {
				query := "SELECT id,argMax(score,"
				version := "enriched_at"
				if table == "signals" {
					version = "synced_at"
				}
				query += version + ") FROM " + table + " WHERE startsWith(id,?) GROUP BY id"
				seen := map[string]bool{}
				require.NoError(t, ch.Select(ctx, func(result driver.Rows) error {
					for result.Next() {
						var id string
						var score uint8
						if err := result.Scan(&id, &score); err != nil {
							return err
						}
						require.EqualValues(t, 30, score)
						require.False(t, seen[id])
						seen[id] = true
					}
					return result.Err()
				}, query, prefix))
				require.Len(t, seen, len(rows))
				for _, f := range rows {
					require.True(t, seen[f.ID])
				}
			}
			require.NoError(t, ch.Select(ctx, func(result driver.Rows) error {
				var count int
				for result.Next() {
					var id, raw string
					if err := result.Scan(&id, &raw); err != nil {
						return err
					}
					var factors []Factor
					require.NoError(t, json.Unmarshal([]byte(raw), &factors))
					require.Equal(t, []Factor{{Source: "base_severity", Points: 30, Detail: "high"}}, factors)
					count++
				}
				require.Equal(t, len(rows), count)
				return result.Err()
			}, "SELECT id,argMax(factors,synced_at) FROM signals WHERE startsWith(id,?) GROUP BY id", prefix))
			samples[len(samples)-1].Exact = true
			t.Logf("%s repeat=%d elapsed=%s allocations=%d", variant, repeat, elapsed, after.TotalAlloc-before.TotalAlloc)
		}
	}
}
