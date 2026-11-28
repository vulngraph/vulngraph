//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

// This diagnostic profiles production SyncWorker calls against isolated real
// stores. Collection is modeled at the Result boundary; no downstream queue
// consumers run, so these phase costs are not integrated throughput evidence.
func TestSyncObservationCosts(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("use benchmark-connector-envelope.sh with PERF_ENVELOPE_TEST=^TestSyncObservationCosts$")
	}
	require.Equal(t, "linux", runtime.GOOS)
	n, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_ASSETS"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 100)
	dir := os.Getenv("PERF_ENVELOPE_DIR")
	require.NotEmpty(t, dir)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, os.Getenv("PERF_POSTGRES_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	queue, err := river.NewClient(riverpgxv5.New(pool), &river.Config{})
	require.NoError(t, err)
	ctx = rivertest.WorkContext(ctx, queue)
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 8)
	require.NoError(t, err)
	defer ch.Close()
	admin, err := db.NewCH(ctx, os.Getenv("PERF_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer admin.Close()
	envelopeBootstrapRuntime(t, ctx, ch)
	traceFile, err := os.Create(filepath.Join(dir, "worker-timeline.jsonl"))
	require.NoError(t, err)
	defer traceFile.Close()
	trace := &envelopeTrace{file: traceFile, active: map[string]int{}, peak: map[string]int{}}
	sampleCtx, stopSamples := context.WithCancel(ctx)
	var samples errgroup.Group
	samples.Go(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("sync cost sampler panic: %v", p)
			}
		}()
		return trace.sample(sampleCtx)
	})
	defer func() { stopSamples(); require.NoError(t, samples.Wait()); require.NoError(t, trace.err) }()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	producer := &envelopeCollector{trace: trace, scopes: []envelopeScope{{Kind: connector.TypeAWS, Index: 0}}}
	registry := collect.NewRegistry()
	registry.Register(connector.TypeAWS, producer)
	id := uuid.NewString()
	cfg, err := json.Marshal(map[string]string{"index": "0", "resources": strconv.Itoa(n)})
	require.NoError(t, err)
	enc, err := cipher.EncryptWithAAD(cfg, []byte("connector:"+id))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,'aws','sync-cost-fixture',$2)", id, enc)
	require.NoError(t, err)
	repo := &syncCostRepo{CHRepo: asset.NewCHRepo(ch)}
	inv := asset.NewService(repo)
	w := &SyncWorker{connectors: conns, registry: registry, assets: inv,
		findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()}
	report := syncCostReport{Version: 1, Source: os.Getenv("PERF_COMMIT"), Assets: n, Edges: n - 1,
		Scope: []string{"one synthetic AWS-shaped connector with 1% 16KiB payloads; no SDK/API calls",
			"real SyncWorker, CIEM, checks, ClickHouse and Postgres; insert-only River queue reset outside timing",
			"initial observation then three unchanged observations in one process/store; natural merge catch-up",
			"production memory governor; CPU/alloc profiles and 250ms resource samples; no forced GC",
			"exact observation/edge readback outside timed regions; no correlation/native graph/enrichment consumers"}}
	t.Cleanup(func() {
		report.Passed = !t.Failed()
		data, e := json.MarshalIndent(report, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "sync-costs.json"), data, 0600))
	})
	first := map[string]time.Time{}
	var previousFP string
	for _, name := range []string{"initial", "unchanged-0", "unchanged-1", "unchanged-2"} {
		_, err = pool.Exec(ctx, "DELETE FROM river_job")
		require.NoError(t, err)
		repo.phases = map[string]syncCostPhase{}
		m := syncCostRun(t, ctx, ch, dir, name, func(qctx context.Context) error {
			return w.Work(qctx, &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: id}})
		})
		m.Phases = repo.phases
		report.Samples = append(report.Samples, m)
		require.Empty(t, m.Error)
		require.NoError(t, admin.Exec(ctx, "SYSTEM FLUSH LOGS"))
		sample := &report.Samples[len(report.Samples)-1]
		err = admin.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				var q syncCostQuery
				if e := rows.Scan(&q.ID, &q.SQL, &q.Milliseconds, &q.ReadRows, &q.ReadBytes, &q.WrittenRows, &q.WrittenBytes, &q.Memory, &q.Exception); e != nil {
					return e
				}
				sample.Queries = append(sample.Queries, q)
			}
			return rows.Err()
		}, `SELECT query_id,normalizeQuery(query),query_duration_ms,read_rows,read_bytes,written_rows,written_bytes,memory_usage,exception_code FROM system.query_log WHERE type!='QueryStart' AND log_comment=? SETTINGS max_threads=1,max_block_size=256`, "sync-cost-"+name)
		require.NoError(t, err)
		require.NotEmpty(t, sample.Queries, "terminal query telemetry is required")
		for _, q := range sample.Queries {
			require.Zero(t, q.Exception, q.SQL)
		}
		c, err := conns.Get(ctx, id)
		require.NoError(t, err)
		if previousFP != "" {
			require.Equal(t, previousFP, c.SyncFingerprint, "exercise the unchanged-fingerprint path")
		}
		previousFP = c.SyncFingerprint
		hashes, err := conns.GetAssetHashes(ctx, id)
		require.NoError(t, err)
		require.Len(t, hashes, n)
		syncCostVerify(t, ctx, inv, n, producer.scopes[0], m.Start, first)
		// Public ByIDs deliberately reports min(discovered_at), while the stored
		// current observation must still carry this sweep's collection clock.
		var observed time.Time
		require.NoError(t, admin.Select(ctx, func(rows driver.Rows) error {
			if !rows.Next() {
				return fmt.Errorf("missing observation clock")
			}
			return rows.Scan(&observed)
		}, `SELECT min(observed) FROM (SELECT argMax(discovered_at,synced_at) AS observed FROM assets GROUP BY id)`))
		require.False(t, observed.Before(m.Start.Truncate(time.Second)))
		sample.Verified = true
		t.Logf("%s assets=%d elapsed=%.3fs allocated=%d queries=%d", name, n, m.Seconds, m.AllocatedBytes, len(sample.Queries))
	}
}

type syncCostReport struct {
	Version int              `json:"version"`
	Source  string           `json:"source"`
	Assets  int              `json:"assets"`
	Edges   int              `json:"edges"`
	Scope   []string         `json:"scope"`
	Samples []syncCostSample `json:"samples"`
	Passed  bool             `json:"passed"`
}

type syncCostPhase struct {
	Calls   int     `json:"calls"`
	Rows    int     `json:"rows"`
	Seconds float64 `json:"seconds"`
}

type syncCostSample struct {
	Name           string                   `json:"name"`
	Start          time.Time                `json:"start"`
	Seconds        float64                  `json:"seconds"`
	AllocatedBytes uint64                   `json:"allocated_bytes"`
	GCs            uint32                   `json:"gc_cycles"`
	Error          string                   `json:"error,omitempty"`
	Phases         map[string]syncCostPhase `json:"phases"`
	Queries        []syncCostQuery          `json:"queries"`
	Verified       bool                     `json:"verified"`
}

type syncCostQuery struct {
	ID           string `json:"id"`
	SQL          string `json:"sql"`
	Milliseconds uint64 `json:"milliseconds"`
	ReadRows     uint64 `json:"read_rows"`
	ReadBytes    uint64 `json:"read_bytes"`
	WrittenRows  uint64 `json:"written_rows"`
	WrittenBytes uint64 `json:"written_bytes"`
	Memory       uint64 `json:"memory_bytes"`
	Exception    int32  `json:"exception_code"`
}

type syncCostRepo struct {
	*asset.CHRepo
	phases map[string]syncCostPhase
}

func (r *syncCostRepo) measure(ctx context.Context, name string, count int, fn func(context.Context) error) (err error) {
	start := time.Now()
	pprof.Do(ctx, pprof.Labels("sync_phase", name), func(ctx context.Context) { err = fn(ctx) })
	p := r.phases[name]
	p.Calls++
	p.Rows += count
	p.Seconds += time.Since(start).Seconds()
	r.phases[name] = p
	return err
}

func (r *syncCostRepo) FirstObservationsByIDs(ctx context.Context, ids []string) (out map[string]time.Time, err error) {
	err = r.measure(ctx, "first_observation_history", len(ids), func(ctx context.Context) error {
		out, err = r.CHRepo.FirstObservationsByIDs(ctx, ids)
		return err
	})
	return out, err
}

func (r *syncCostRepo) UpsertAssets(ctx context.Context, rows []asset.Asset) error {
	return r.measure(ctx, "asset_writes", len(rows), func(ctx context.Context) error { return r.CHRepo.UpsertAssets(ctx, rows) })
}

func (r *syncCostRepo) UpsertEdges(ctx context.Context, rows []asset.Edge) error {
	return r.measure(ctx, "edge_writes", len(rows), func(ctx context.Context) error { return r.CHRepo.UpsertEdges(ctx, rows) })
}

func syncCostRun(t *testing.T, ctx context.Context, ch *db.CH, dir, name string, fn func(context.Context) error) syncCostSample {
	t.Helper()
	writeProfile := func(suffix string) {
		f, err := os.Create(filepath.Join(dir, name+suffix+".pb.gz"))
		require.NoError(t, err)
		require.NoError(t, pprof.Lookup("allocs").WriteTo(f, 0))
		require.NoError(t, f.Close())
	}
	writeProfile("-alloc-before")
	f, err := os.Create(filepath.Join(dir, name+"-cpu.pb.gz"))
	require.NoError(t, err)
	require.NoError(t, pprof.StartCPUProfile(f))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	sample := syncCostSample{Name: name, Start: time.Now().UTC()}
	err = fn(ch.WithQuerySettings(ctx, map[string]any{"log_comment": "sync-cost-" + name, "log_queries": 1, "log_queries_probability": 1}))
	sample.Seconds = time.Since(sample.Start).Seconds()
	runtime.ReadMemStats(&after)
	sample.AllocatedBytes, sample.GCs = after.TotalAlloc-before.TotalAlloc, after.NumGC-before.NumGC
	if err != nil {
		sample.Error = err.Error()
	}
	pprof.StopCPUProfile()
	require.NoError(t, f.Close())
	writeProfile("-alloc-after")
	return sample
}

func syncCostVerify(t *testing.T, ctx context.Context, inv *asset.Service, n int, scope envelopeScope, since time.Time, first map[string]time.Time) {
	t.Helper()
	for start := 0; start < n; start += 500 {
		want := map[string]asset.Asset{}
		edges := map[scaleEdgeKey]asset.Edge{}
		ids := make([]string, 0, 500)
		for i := start; i < min(start+500, n); i++ {
			a := envelopeAsset(0, i, 0, since, scope)
			want[a.ID] = a
			ids = append(ids, a.ID)
			if i > 0 {
				dst, dstType, kind := scope.target()
				edges[scaleEdgeKey{a.ID, kind, dst}] = asset.Edge{SrcID: a.ID, DstID: dst, SrcType: a.Type, DstType: dstType, EdgeType: kind}
			}
		}
		verifySyncReadback(t, ctx, inv, want, edges)
		got, err := inv.ByIDs(ctx, ids)
		require.NoError(t, err)
		require.Len(t, got, len(ids))
		for _, a := range got {
			require.False(t, a.LastSeen.Before(since.Add(-time.Millisecond)), a.ID)
			if prior, ok := first[a.ID]; ok {
				require.Equal(t, prior, a.FirstDiscoveredAt, a.ID)
				require.False(t, a.DiscoveredAt.Before(prior), a.ID)
			} else {
				require.False(t, a.FirstDiscoveredAt.Before(since.Truncate(time.Second)), a.ID)
				first[a.ID] = a.FirstDiscoveredAt
			}
		}
	}
}
