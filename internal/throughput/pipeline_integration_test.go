//go:build integration

package throughput

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/migrate"
)

type measurement struct {
	Scenario          string             `json:"scenario"`
	Path              string             `json:"sync_path"`
	Seconds           float64            `json:"seconds"`
	Phases            map[string]float64 `json:"phase_seconds"`
	Nodes             int64              `json:"resident_nodes"`
	Edges             int64              `json:"resident_edges"`
	EdgesPerSecond    float64            `json:"resident_edges_per_second"`
	HeapBytes         uint64             `json:"go_heap_bytes_after"`
	AllocatedBytes    uint64             `json:"go_allocated_bytes"`
	PeakRSSBytes      int64              `json:"process_peak_rss_bytes"`
	SignalRows        int64              `json:"signal_rows_written"`
	SignalLockSeconds float64            `json:"signal_write_lock_seconds"`
	Queries           []queryCost        `json:"queries"`
	ReadRows          uint64             `json:"read_rows"`
	ReadBytes         uint64             `json:"read_bytes"`
	MaxQueryMemory    uint64             `json:"max_query_memory_bytes"`
	Error             string             `json:"error,omitempty"`
}

func (*measurement) ObserveEngineSync(_ string, _ float64)              {}
func (m *measurement) ObserveEnginePhase(phase string, seconds float64) { m.Phases[phase] += seconds }

type report struct {
	Passed         bool                  `json:"passed"`
	Version        int                   `json:"format_version"`
	FixtureVersion int                   `json:"fixture_version"`
	Commit         string                `json:"commit"`
	GoVersion      string                `json:"go_version"`
	Platform       string                `json:"platform"`
	GoMaxProcs     int                   `json:"gomaxprocs"`
	GraphMemoryMB  int                   `json:"engine_buffer_mb"`
	Started        time.Time             `json:"started_at"`
	Profile        profile               `json:"profile"`
	SeedSeconds    float64               `json:"seed_seconds"`
	Rows           rowCounts             `json:"rows"`
	Measurements   []*measurement        `json:"measurements"`
	Lineage        []lineageMeasurement  `json:"lineage"`
	Deletion       []deletionMeasurement `json:"deletion"`
}

// This adapter changes only the result shape. The expensive rollup is the real
// finding service query, including its production timeout and joins.
type signalSource struct{ findings *finding.Service }

func (s signalSource) SignalsByResource(ctx context.Context) (map[string]graphstore.NodeSignals, error) {
	raw, err := s.findings.SignalsByResource(ctx)
	if err != nil {
		return nil, fmt.Errorf("finding rollup: %w", err)
	}
	out := make(map[string]graphstore.NodeSignals, len(raw))
	for id, r := range raw {
		n := graphstore.NewNodeSignals()
		n.HasKEV, n.Exploitable, n.MaxScore, n.PrivescCount, n.CveID = r.HasKEV, r.Exploitable, int(r.MaxScore), r.PrivescCount, r.CveID
		out[id] = n
	}
	return out, nil
}

const recordExposureSweep = `INSERT INTO correlate_sweeps (rule,view_version) VALUES (?,now64(9))`

const changeSignals = `INSERT INTO finding_enrichment (id,score,score_band,known_exploited,enriched_at)
 VALUES ('bench-finding-cspm0',95,'critical',1,toDateTime64(?,3))`

func isolatedURL(raw, scheme string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == scheme && u.Hostname() == "127.0.0.1" && u.Port() != "" && u.Path == "/vg_perf"
}

func TestPipelineThroughput(t *testing.T) {
	if os.Getenv("PERF_ISOLATED") != "1" {
		t.Skip("run scripts/benchmark-pipeline.sh to create disposable databases")
	}
	p, err := dataset(os.Getenv("PERF_PROFILE"))
	require.NoError(t, err)
	bufferMB := 256
	if p.Workloads >= 600000 {
		bufferMB = 1280
	}
	if v := os.Getenv("PERF_GRAPH_MB"); v != "" {
		bufferMB, err = strconv.Atoi(v)
		require.NoError(t, err)
	}
	require.GreaterOrEqual(t, bufferMB, 64)
	require.LessOrEqual(t, bufferMB, 16384)
	pgDSN, chDSN := os.Getenv("PERF_POSTGRES_URL"), os.Getenv("PERF_CLICKHOUSE_URL")
	require.True(t, isolatedURL(pgDSN, "postgres") && isolatedURL(chDSN, "clickhouse"), "benchmark requires loopback URLs to the vg_perf database")
	require.NotEmpty(t, os.Getenv("PERF_REPORT"))
	r := report{Version: 1, FixtureVersion: 1, Commit: os.Getenv("PERF_COMMIT"), GoVersion: runtime.Version(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH, GoMaxProcs: runtime.GOMAXPROCS(0), GraphMemoryMB: bufferMB, Started: time.Now().UTC(), Profile: p}
	t.Cleanup(func() {
		b, e := json.MarshalIndent(r, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(os.Getenv("PERF_REPORT"), append(b, '\n'), 0600))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	require.NoError(t, waitForStores(ctx, pgDSN, chDSN))
	require.NoError(t, migrate.Run(ctx, pgDSN, chDSN))
	ch, err := db.NewCH(ctx, chDSN, 4)
	require.NoError(t, err)
	defer func() { _ = ch.Close() }()
	before, err := counts(ctx, ch)
	require.NoError(t, err)
	require.Zero(t, before.Assets, "refusing to seed an occupied database")
	require.Zero(t, before.Edges, "refusing to seed an occupied database")
	// Seeded two hours back so the exposure sweep recorded below, whose view is
	// taken now, covers every asset: an asset first seen within
	// asset.FirstSeenInsertMargin of the view is uncorrelated, and its reach unknown.
	stamp := time.Now().Add(-2 * time.Hour).Unix()
	start := time.Now()
	require.NoError(t, seed(ctx, ch, p, stamp))
	// A fresh full exposure sweep stands behind the seeded edges, as correlate
	// records after a full sweep. Without one, not reaching a node is no
	// measurement and the graph serves it as unknown (asserted after the loop).
	require.NoError(t, ch.Exec(ctx, recordExposureSweep, asset.ExposureReachabilityRule))
	r.SeedSeconds = time.Since(start).Seconds()
	r.Rows, err = counts(ctx, ch)
	require.NoError(t, err)
	require.Equal(t, p.coreNodes()+p.Packages, r.Rows.Assets)
	require.Equal(t, p.coreEdges()+p.Memberships, r.Rows.Edges, "duplicate or missing fixture edges")
	inv := asset.NewService(asset.NewCHRepo(ch))
	signals := signalSource{finding.NewService(finding.NewCHRepo(ch))}
	svc, err := graphstore.Open(bufferMB, 2, "")
	require.NoError(t, err)
	defer svc.Close()
	for _, scenario := range []struct{ name, path string }{
		{"initial_build", "full"}, {"unchanged_1", "noop"}, {"unchanged_2", "noop"},
		{"finding_update", "signals"}, {"topology_update_1pct", "full"}, {"unchanged_after_update", "noop"},
	} {
		if scenario.name == "finding_update" {
			require.NoError(t, ch.Exec(ctx, changeSignals, stamp+2))
		}
		if scenario.name == "topology_update_1pct" {
			require.NoError(t, ch.Exec(ctx, changeTopology, stamp+2))
		}
		m := &measurement{Scenario: scenario.name, Phases: map[string]float64{}}
		r.Measurements = append(r.Measurements, m)
		svc.WithSyncMetrics(m)
		comment := fmt.Sprintf("vg-perf-%d-%s", r.Started.UnixNano(), scenario.name)
		qctx := ch.WithQuerySettings(ctx, map[string]any{"log_comment": comment, "log_queries": 1, "log_queries_probability": 1})
		var memBefore, memAfter runtime.MemStats
		runtime.ReadMemStats(&memBefore)
		start = time.Now()
		syncErr := svc.SyncFromSources(qctx, 0, inv, inv, signals)
		m.Seconds = time.Since(start).Seconds()
		runtime.ReadMemStats(&memAfter)
		m.HeapBytes, m.AllocatedBytes = memAfter.HeapAlloc, memAfter.TotalAlloc-memBefore.TotalAlloc
		var usage syscall.Rusage
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
		m.PeakRSSBytes = usage.Maxrss
		if runtime.GOOS == "linux" {
			m.PeakRSSBytes *= 1024
		}
		m.Path, m.Nodes = svc.LastSyncPath(), svc.NodeCount()
		if m.Path == "signals" {
			var held time.Duration
			m.SignalRows, held = svc.SignalRefreshStats()
			m.SignalLockSeconds = held.Seconds()
		}
		var dropped, missing int64
		m.Edges, dropped, missing = svc.EdgeLoadStats()
		if m.Path == "full" && syncErr == nil {
			m.EdgesPerSecond = float64(m.Edges) / m.Seconds
		}
		if syncErr != nil {
			m.Error = syncErr.Error()
		}
		m.Queries, err = costs(ctx, ch, comment)
		require.NoError(t, err)
		for _, q := range m.Queries {
			m.ReadRows += q.ReadRows
			m.ReadBytes += q.ReadBytes
			m.MaxQueryMemory = max(m.MaxQueryMemory, q.Memory)
		}
		t.Logf("%s: path=%s seconds=%.3f nodes=%d edges=%d queries=%d read_rows=%d max_query_memory=%d peak_rss=%d",
			scenario.name, m.Path, m.Seconds, m.Nodes, m.Edges, len(m.Queries), m.ReadRows, m.MaxQueryMemory, m.PeakRSSBytes)
		require.NoError(t, syncErr)
		require.NotEmpty(t, m.Queries, "query logging is required; empty telemetry is not success")
		// One asset read, critical/bulk edge reads, package risk, findings, and
		// the internet-reachability sweep's completion time (exposure is unknown,
		// not "not exposed", without a fresh sweep; a one-row read).
		// A new read must be reviewed explicitly rather than hiding N+1 growth.
		require.Len(t, m.Queries, 6, "graph refresh query count changed")
		// Bound storage work independently of timing. The edge-type index must
		// keep package rows out of unrelated topology scans.
		require.LessOrEqual(t, m.ReadRows, 3*(r.Rows.AssetVersions+r.Rows.EdgeVersions), "read amplification exceeded fixture budget")
		require.Equal(t, scenario.path, m.Path)
		require.EqualValues(t, p.coreNodes(), m.Nodes, "packages must stay outside the resident graph")
		require.EqualValues(t, p.coreEdges(), m.Edges, "every core edge must survive the load")
		require.Zero(t, dropped)
		require.Zero(t, missing)
		public, err := svc.TryNodeSignals(ctx, "pod-0")
		require.NoError(t, err)
		// ingress-0's exposed_to_internet edge carries no public_access tier, so
		// it is a possible seed (asset.ExposureEdgeTier) entering at
		// possibleSeedDepth 1: ingress-0 1, routes_to service-0 2, targets pod-0 3.
		require.Equal(t, 3, public.InternetHops)
		private, err := svc.TryNodeSignals(ctx, "pod-10")
		require.NoError(t, err)
		require.Equal(t, graphstore.ReachNone, private.InternetHops)
		if scenario.name == "finding_update" {
			require.EqualValues(t, 1, m.SignalRows, "one changed finding must write only its affected native node")
			require.True(t, public.HasKEV)
		}
		// A changed digest/full rebuild is insufficient: verify the graph's
		// public read path actually exposes the changed name and its topology.
		result, err := svc.RunCypher(ctx, "MATCH (p:K8sWorkload {id:'pod-0'})-[r:RunsImage]->(i:Asset) RETURN p,r,i", 10, 10)
		require.NoError(t, err)
		require.Len(t, result.Edges, 1)
		require.Len(t, result.Nodes, 2)
		wantName := "bench-0"
		if scenario.name == "topology_update_1pct" || scenario.name == "unchanged_after_update" {
			wantName += "-updated"
		}
		found := false
		for _, n := range result.Nodes {
			if n.ID == "pod-0" {
				require.Equal(t, wantName, n.Name)
				found = true
			}
		}
		require.True(t, found)
	}
	r.Lineage = measureLineage(t, ctx, ch, inv, svc, p)
	// With no exposure sweep on record, pod-10's unreached state is unknown, not
	// measured unreachable; pod-0's modeled path is still served.
	require.NoError(t, ch.Exec(ctx, "TRUNCATE TABLE correlate_sweeps"))
	require.NoError(t, svc.SyncFromSources(ctx, 0, inv, inv, signals))
	unswept, err := svc.TryNodeSignals(ctx, "pod-10")
	require.NoError(t, err)
	require.Equal(t, graphstore.ReachUnknown, unswept.InternetHops)
	public, err := svc.TryNodeSignals(ctx, "pod-0")
	require.NoError(t, err)
	require.Equal(t, 3, public.InternetHops)
	r.Deletion = measureDeletion(t, ctx, pgDSN, p)
	r.Passed = true
}
