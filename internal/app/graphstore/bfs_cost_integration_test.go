//go:build integration

package graphstore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"
	"github.com/vulngraph/vulngraph/internal/perfassurance"
)

type nativeRiskSample struct {
	Seconds        float64            `json:"seconds"`
	AllocatedBytes uint64             `json:"allocated_bytes"`
	Phases         map[string]float64 `json:"phases"`
	ProcessStatus  string             `json:"process_status_after"`
	Error          string             `json:"error,omitempty"`
	Verified       bool               `json:"verified"`
}

func TestNativeRiskPropagationCosts(t *testing.T) { runNativeRiskCosts(t, false) }

func TestNativeRiskRefreshCosts(t *testing.T) { runNativeRiskCosts(t, true) }

func runNativeRiskCosts(t *testing.T, refresh bool) {
	t.Helper()
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("opt-in isolated native build diagnostic")
	}
	require.Equal(t, "linux", runtime.GOOS)
	n, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_ASSETS"))
	require.NoError(t, err)
	dir := os.Getenv("PERF_ENVELOPE_DIR")
	require.NotEmpty(t, dir)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	app, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer app.Close()
	admin, err := db.NewCH(ctx, os.Getenv("PERF_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer admin.Close()
	bootstrap, bootstrapErr := perfassurance.BootstrapWorker(ctx, app, admin, 1280, perfassurance.WorkerDatabaseQueries{
		Session: `SELECT name,value FROM system.settings WHERE name IN ('max_threads','max_memory_usage','max_execution_time','max_block_size','enable_shared_storage_snapshot_in_query')`,
		Server:  `SELECT name,value FROM system.server_settings WHERE name IN ('max_server_memory_usage','max_concurrent_queries')`,
	})
	data, err := json.MarshalIndent(bootstrap, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "runtime-bootstrap.json"), data, 0600))
	require.NoError(t, bootstrapErr)
	assets, edges := riskCostFixture(n, "sparse")
	for i := range assets {
		assets[i].Type = "iam_role"
		assets[i].Provider = "aws"
	}
	for i := range edges {
		edges[i].EdgeType = "can_assume"
		edges[i].SrcType = "iam_role"
		edges[i].DstType = "iam_role"
	}
	want := referenceRiskScores(assets, edges)
	for _, a := range assets {
		if _, ok := want[a.ID]; !ok {
			want[a.ID] = a.RiskScore
		}
	}
	report := struct {
		Source  string             `json:"source"`
		Assets  int                `json:"assets"`
		Edges   int                `json:"edges"`
		Scope   []string           `json:"scope"`
		Samples []nativeRiskSample `json:"samples"`
		Passed  bool               `json:"passed"`
		Refresh bool               `json:"score_refresh"`
	}{Source: os.Getenv("PERF_COMMIT"), Assets: n, Edges: len(edges), Refresh: refresh, Scope: []string{
		"three measured operations in one Linux process; production memory governor and source/build/swap code",
		"synthetic role cycle; typed asset/edge source stubs exclude ClickHouse inventory reads and correlation",
		"independent serial score oracle retained outside timing; allocation totals exclude oracle, process high-water includes it",
		"all loaded role scores and relationship count verified after every native publication; no concurrency or estate capacity claim"}}
	t.Cleanup(func() {
		report.Passed = !t.Failed()
		b, e := json.MarshalIndent(report, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "native-risk-costs.json"), b, 0600))
	})
	var refreshService *Service
	if refresh {
		refreshService, err = Open("", 1280, 2, 2, "")
		require.NoError(t, err)
		defer refreshService.Close()
		refreshService.SetLoadThreads(2)
		require.NoError(t, refreshService.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
		report.Scope = append(report.Scope, "one untimed initial native build; each measured score-only refresh changes at most1000 base scores, with a complete persisted-score oracle")
	} else {
		report.Scope = append(report.Scope, "three fresh native builds")
	}
	for repeat := range 3 {
		func() {
			svc := refreshService
			var e error
			if !refresh {
				svc, e = Open("", 1280, 2, 2, "")
				require.NoError(t, e)
				defer svc.Close()
				svc.SetLoadThreads(2)
			} else {
				for i := 0; i < min(1000, n); i++ {
					at := (i * 997) % n
					base := uint8(at % 101)
					assets[at].RiskScore = base
					if repeat%2 == 0 {
						if base == 100 {
							assets[at].RiskScore = 99
						} else {
							assets[at].RiskScore = base + 1
						}
					}
				}
				want = referenceRiskScores(assets, edges)
				for _, a := range assets {
					if _, ok := want[a.ID]; !ok {
						want[a.ID] = a.RiskScore
					}
				}
			}
			recorder := &fakeSyncRecorder{}
			svc.WithSyncMetrics(recorder)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			e = svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{})
			elapsed := time.Since(start).Seconds()
			runtime.ReadMemStats(&after)
			status, statusErr := os.ReadFile("/proc/self/status")
			sample := nativeRiskSample{Seconds: elapsed, AllocatedBytes: after.TotalAlloc - before.TotalAlloc, Phases: map[string]float64{}, ProcessStatus: string(status)}
			for _, p := range recorder.phases {
				sample.Phases[p.name] += p.seconds
			}
			if e != nil {
				sample.Error = e.Error()
			}
			report.Samples = append(report.Samples, sample)
			require.NoError(t, e)
			require.NoError(t, statusErr)
			if refresh {
				require.Equal(t, []string{syncPathSignals}, recorder.paths)
			} else {
				require.Equal(t, []string{syncPathFull}, recorder.paths)
				require.Positive(t, sample.Phases[phaseCopy])
				require.Positive(t, sample.Phases[phaseBFS])
			}
			require.NoError(t, verifyNativeRiskScores(ctx, svc, want))
			count, e := svc.RunCypher(ctx, `MATCH ()-[r:CanAssume]->() RETURN count(r) AS n`, 1, 1)
			require.NoError(t, e)
			require.Len(t, count.Rows, 1)
			require.Equal(t, int64(len(edges)), count.Rows[0]["n"])
			report.Samples[len(report.Samples)-1].Verified = true
			t.Logf("native repeat=%d nodes=%d seconds=%.3f bfs=%.3f alloc=%d", repeat, n, elapsed, sample.Phases[phaseBFS], sample.AllocatedBytes)
		}()
	}
}

func verifyNativeRiskScores(ctx context.Context, svc *Service, want map[string]uint8) error {
	return svc.withRead(ctx, time.Minute, func(conn *ladybug.Connection) error {
		result, err := conn.Query(`MATCH (n:IamRole) WHERE starts_with(n.id,'risk-') RETURN n.id,n.score`)
		if err != nil {
			return err
		}
		defer result.Close()
		seen := make(map[string]bool, len(want))
		for result.HasNext() {
			tuple, e := result.Next()
			if e != nil {
				if tuple != nil {
					tuple.Close()
				}
				return e
			}
			row, e := tuple.GetAsSlice()
			tuple.Close()
			if e != nil {
				return e
			}
			id, ok := row[0].(string)
			if !ok {
				return fmt.Errorf("non-string native ID: %T", row[0])
			}
			score, ok := want[id]
			if !ok || seen[id] || fmt.Sprint(row[1]) != strconv.Itoa(int(score)) {
				return fmt.Errorf("native score mismatch for %s: %v, expected %d", id, row[1], score)
			}
			seen[id] = true
		}
		if len(seen) != len(want) {
			return fmt.Errorf("native scores: %d rows, expected %d", len(seen), len(want))
		}
		return nil
	})
}
