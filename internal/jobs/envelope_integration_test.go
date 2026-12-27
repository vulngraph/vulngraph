//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/httpsrv"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/memlimit"
	"github.com/vulngraph/vulngraph/internal/perfassurance"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

var envelopeQueues = []string{queueSync, queueEnrich, queueCorrelate, queueGraph, queueDangling}

// A superseded wakeup is explained only when the retained successor proves the
// same shard, higher priority and later identity. Unexplained cancellation and
// discarded jobs remain failures. The separate raw attempt audit also retains
// errors from jobs that later completed; this CASE does not excuse those errors.
const envelopeQueueStatesQ = `SELECT j.queue, CASE
 WHEN j.kind='enrich_sweep' AND j.args->>'backfill_only' IS DISTINCT FROM 'true'
  AND COALESCE((j.metadata->>'snoozes')::int,0)=0 AND j.state='scheduled' AND j.scheduled_at>now()
 THEN 'future_periodic'
 WHEN j.kind IN ('enrich_batch','reenrich_batch') AND j.state='cancelled' AND COALESCE(cardinality(j.errors),0)=0 AND EXISTS (
  SELECT 1 FROM river_job next WHERE next.id=(j.metadata #>> '{output,enrichment_promoted_to}')::bigint
  AND next.id>j.id AND next.kind=j.kind AND next.queue=j.queue
  AND next.args->>'shard'=j.args->>'shard' AND next.priority<j.priority
  AND next.priority=(j.metadata #>> '{output,priority}')::int)
 THEN 'priority_promoted'
 ELSE j.state::text END AS observed_state, count(*)
 FROM river_job j WHERE j.queue=ANY($1) GROUP BY j.queue,observed_state`

type envelopeReport struct {
	Version           int                      `json:"version"`
	Source            string                   `json:"source"`
	Platform          string                   `json:"platform"`
	Connectors        int                      `json:"configured_connectors"`
	Resources         int                      `json:"fixture_assets_excluding_stable_sentinel"`
	Dense             *envelopeDensePlan       `json:"dense_findings,omitempty"`
	CollectHoldMillis int                      `json:"modeled_whole_result_hold_milliseconds"`
	WholeResult       bool                     `json:"findings_collected_as_whole_result"`
	Sizes             []int                    `json:"connector_asset_counts"`
	Scopes            []envelopeScope          `json:"connector_scopes"`
	Queues            map[string]int           `json:"queue_worker_limits"`
	Peak              map[string]int           `json:"observed_active_peaks"`
	Memory            memlimit.Budget          `json:"go_memory_budget"`
	Waves             []map[string]any         `json:"waves"`
	Reads             map[string]soakLatency   `json:"reads"`
	Schedule          map[string]any           `json:"enrichment_schedule"`
	Freshness         []envelopeFreshnessAudit `json:"all_expected_finding_freshness"`
	Failures          []string                 `json:"failures"`
	Passed            bool                     `json:"passed"`
	Scope             []string                 `json:"scope_and_gaps"`
}

func TestConnectorMemoryEnvelope(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("use scripts/benchmark-connector-envelope.sh")
	}
	require.Equal(t, "linux", runtime.GOOS, "measure worker cgroup and native RSS together")
	n, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_CONNECTORS"))
	require.NoError(t, err)
	resources, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_ASSETS"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 2)
	scopes, err := envelopeScopes(os.Getenv("PERF_ENVELOPE_SCOPE_COUNTS"), n)
	require.NoError(t, err)
	require.Len(t, scopes, n)
	require.GreaterOrEqual(t, resources, n*20)
	dir := os.Getenv("PERF_ENVELOPE_DIR")
	require.NotEmpty(t, dir)
	tempRoot := t.TempDir()
	t.Setenv("TMPDIR", tempRoot)
	runLimit := 55 * time.Minute
	if raw := os.Getenv("PERF_ENVELOPE_TIMEOUT_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		require.NoError(t, err)
		require.GreaterOrEqual(t, seconds, 60)
		require.LessOrEqual(t, seconds, 10800)
		runLimit = time.Duration(seconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), runLimit)
	defer cancel()
	traceFile, err := os.Create(filepath.Join(dir, "worker-timeline.jsonl"))
	require.NoError(t, err)
	trace := &envelopeTrace{file: traceFile, active: map[string]int{}, peak: map[string]int{}}
	defer traceFile.Close()
	r := &envelopeReport{Version: 12, Source: os.Getenv("PERF_COMMIT"), Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Connectors: n, Resources: resources, Scopes: scopes, Sizes: envelopeScopeSizes(scopes, resources), Queues: map[string]int{},
		Scope: []string{"one worker replica; production queue concurrency", "provider round-robin admission; version4 grouped providers sequentially", "production five-second coalescer; prior version5 flushed only after sync drain", "production enrichment periodic recurrence and offset; explicit inventory waves and final graph reconciliation", "synthetic per-provider Collect Result allocation; no SDK/API cost or quota proof",
			"25 correlation rules; default CSPM checks; four local enrichment sources; native graph",
			"HTTP domain handlers over loopback; no authentication middleware or browser",
			"250ms worker samples include benchmark observer; no harness-injected GC, production idle reclamation active; native allocator bytes not separately available",
			"temporary file peaks include visible native files and unlinked open correlation spools; Docker disk is not a Kubernetes ephemeral-storage quota",
			"atomic graph pointer swap does not prove a committed cross-table ClickHouse generation",
			"proof-aware fallback deletion behavior has a separate adversarial replay; raw delayed correlation rows are counted explicitly",
			"wave drain excludes future scheduled enrichment wakeups; independent final factor oracle enforces freshness",
			"priority promotion retains cancelled wakeups plus verified higher-priority successors; unexplained cancellations remain failures",
			"no external feeds, scans, LLM, additional replicas or 24-hour soak"}}
	expectedFindings := 0
	for _, size := range r.Sizes {
		expectedFindings += (size + 98) / 100
	}
	r.Dense, err = newEnvelopeDense(os.Getenv("PERF_ENVELOPE_FINDINGS_PER_ASSET"), r.Sizes)
	require.NoError(t, err)
	if r.Dense != nil {
		ctx = context.WithValue(ctx, envelopeDenseKey{}, r.Dense)
		expectedFindings = r.Dense.Total
		trace.aggregateEnrichment = true
		r.Scope = append(r.Scope, "dense skew repeats 300,60,10,10,10,2,2,2,2,2 and ten zero-finding assets; mean20, all synthetic misconfiguration findings",
			"native dense oracle checks all workload labels/IDs with exact counts; scores for non-anchor Asset/K8sWorkload; Repo has no score column and propagated anchor scores are not asserted",
			"cold real finding ingestion and enrichment; no preseeded scores or accelerated scheduler; dense audit streams all expected IDs, static severity only",
			"dense successful enrichment trace events aggregated; no unbounded per-finding observer map; persisted job attempts retained")
	}
	r.Schedule = map[string]any{"recurrence_seconds": defaultEnrichInterval.Seconds(), "startup_scheduled_offset_seconds": 480, "recurring_scheduled_offset_seconds": 0,
		"source_key_page_rows": 8192, "source_pages_per_execution_max": 64, "requested_source_keys_per_execution": 512 * 1024, "soft_execution_seconds": 5,
		"checkpoint_max_raw_keys": enrichwork.MaxRequestRows,
		"scoring_batch_rows":      enrichwork.PageRows, "pending_shards": enrichwork.Shards,
		"pending_max_rows_per_shard": 512, "expected_fixture_findings": expectedFindings,
		"freshness_diagnostic_seconds": 1800,
		"qualification":                "private batch prototype; durable raw-key progress is enumeration only, not scoring completion; ordinary new-pass recurrence unchanged"}

	var freshnessState atomic.Uint32 // 0 awaiting witness, 1 timely witness, 2 deadline missed
	t.Cleanup(func() {
		if freshnessState.Load() == 2 {
			r.Failures = append(r.Failures, "no complete full-corpus changed-factor witness within 1800s")
			r.Passed = false
		}
		r.Passed = r.Passed && !t.Failed()
		if t.Failed() && len(r.Failures) == 0 {
			r.Failures = append(r.Failures, "integration assertion failed; retained run.log has the exact assertion")
		}
		trace.mu.Lock()
		r.Peak = trace.peak
		traceErr := trace.err
		trace.mu.Unlock()
		if traceErr != nil {
			r.Passed = false
			r.Failures = append(r.Failures, "resource sampler: "+traceErr.Error())
			t.Error(traceErr)
		}
		b, e := json.MarshalIndent(r, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "envelope.json"), b, 0600))
	})
	sampleCtx, stopSamples := context.WithCancel(ctx)
	var samples errgroup.Group
	samples.Go(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("sample panic: %v", p)
			}
		}()
		return trace.sample(sampleCtx)
	})
	defer func() { stopSamples(); require.NoError(t, samples.Wait()) }()
	pool, err := db.NewPool(ctx, os.Getenv("PERF_POSTGRES_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 8)
	require.NoError(t, err)
	defer ch.Close()
	r.Memory = envelopeBootstrapRuntime(t, ctx, ch).Policy
	capacity := worklimit.NewContainer()
	capacity.Refresh()
	r.Scope = append(r.Scope, "shared production worker admission before collection and graph startup; deferred jobs remain pending")
	samples.Go(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("capacity monitor panic: %v", p)
			}
		}()
		capacity.Monitor(sampleCtx)
		return nil
	})
	defer func() { trace.write(map[string]any{"event": "worker_capacity_final", "capacity": capacity.Status()}) }()
	lastWave := -1
	defer func() {
		if lastWave < 0 {
			return
		}
		// An audit's duration grows with the fixture; the wave audits run under
		// the test's own deadline.
		auditCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
		defer done()
		audit, err := envelopeAuditFreshness(auditCtx, ch, r.Sizes, scopes, lastWave, "final_before_cleanup")
		r.Freshness = append(r.Freshness, audit)
		if err != nil {
			r.Failures = append(r.Failures, "final freshness audit: "+err.Error())
			r.Passed = false
		}
	}()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	// Wired as the worker wires it: writers record against the load-set marker
	// and the graph reads the load set only when the marker moved, so a change
	// the marker misses fails the native oracle below.
	loadSet := loadset.NewService(loadset.NewPGRepo(pool))
	inv := asset.NewService(asset.NewCHRepo(ch)).WithDeletionProofs(conns).WithLoadSetMarker(loadSet)
	cache := enrichcache.NewService(enrichcache.NewPGRepo(pool))
	findings := finding.NewService(finding.NewCHRepo(ch)).WithResolveObserver(cache)
	stable := asset.Asset{ID: "envelope-stable", Name: "stable", Type: "container_image", Provider: asset.ProviderAWS, LastSeen: time.Now()}
	require.NoError(t, inv.Ingest(ctx, []asset.Asset{stable}, nil))
	graph, err := graphstore.Open(1280, 2, "")
	require.NoError(t, err)
	defer graph.Close()
	graph.WithSyncMetrics(trace)
	graph.WithWorkCapacity(envelopeGraphCapacity{capacity, trace})
	signals := soakSignals{findings}
	syncGraph := EngineSyncFn(func(ctx context.Context) error {
		finish := trace.begin("graph", "")
		err := graph.SyncIfLoadSetChanged(ctx, envelopeLoadSetMarker{loadSet}, inv, inv, signals)
		finish(err)
		return err
	})
	require.NoError(t, syncGraph.Sync(ctx))
	nativeBaseline := envelopeNativeCount(t, ctx, graph, "MATCH (n) RETURN count(n) AS n")
	hold, err := strconv.Atoi(os.Getenv("PERF_ENVELOPE_COLLECT_HOLD_MS"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, hold, 0)
	require.LessOrEqual(t, hold, 5000, "modeled collection hold is bounded")
	r.CollectHoldMillis = hold
	producer := &envelopeCollector{trace: trace, hold: time.Duration(hold) * time.Millisecond, scopes: scopes, dense: r.Dense}
	// The collector streams its findings unless the run asks for the path a
	// collector that does not stream takes, to measure the two against each other.
	var registered collect.Collector = producer
	if r.WholeResult = os.Getenv("PERF_ENVELOPE_WHOLE_RESULT") == "1"; r.WholeResult {
		registered = wholeResultOnly{collector: producer}
	}
	registry := collect.NewRegistry()
	for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGCP, connector.TypeKubernetes, connector.TypeGitHub} {
		registry.Register(kind, registered)
	}
	ids := make([]string, n)
	for i, size := range r.Sizes {
		ids[i] = uuid.NewString()
		config := map[string]string{"index": strconv.Itoa(i), "resources": strconv.Itoa(size)}
		if scopes[i].Kind == connector.TypeKubernetes {
			config["cluster_name"] = fmt.Sprintf("synthetic-cluster-%04d", i)
		}
		cfg, e := json.Marshal(config)
		require.NoError(t, e)
		enc, e := cipher.EncryptWithAAD(cfg, []byte("connector:"+ids[i]))
		require.NoError(t, e)
		_, e = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,$2,$3,$4)", ids[i], scopes[i].Kind, fmt.Sprintf("envelope-%d", i), enc)
		require.NoError(t, e)
	}
	correlation := &envelopeCorrelator{Service: correlate.NewService(correlate.NewCHRepo(ch), inv, envelopeCorrelationRules()).WithViewMetrics(trace), trace: trace}
	limits, err := correlate.StagedViewLimitsFromEnv(os.Getenv)
	require.NoError(t, err)
	correlation.WithStagedViews(limits)
	r.Scope = append(r.Scope, "current bounded correlation reader, rule streams and publication; logical limits recorded independently of process memory")
	trace.write(map[string]any{"event": "correlation_budgets", "limits": limits})
	blast := &soakBlast{assets: inv, graph: graph}
	observed := &soakEnricher{service: enrich.NewService(findings, enrich.NewSignalCHRepo(ch), []enrich.Source{
		enrich.BaseSeverity{}, enrich.KEV{}, enrich.ExposureType{}, enrich.BlastRadius{Sweep: blast, Counter: blast, Provider: blast}}), values: map[string]soakEnrichmentValue{}}
	observed.skipObservation = r.Dense != nil
	workers := river.NewWorkers()
	river.AddWorker(workers, &envelopeSyncWorker{SyncWorker: &SyncWorker{connectors: conns, registry: registry, assets: inv, findings: findings, checks: checks.Default(), pending: newCorrelatePendingRepo(pool)}, trace: trace})
	registerEnrichmentWorkers(workers, pool, &EnrichWorker{enrich: &envelopeEnricher{soakEnricher: observed, trace: trace}, findings: newEnrichFindingFetcher(findings), cache: cache, graph: envelopeGraphContext{graph}}, findings)
	river.AddWorker(workers, &CorrelateWorker{correlate: correlation, assets: inv, findings: findings, enrichCache: cache, refresh: syncRequester{syncGraph}, findingsList: findings, derivedAssets: inv, loadSet: inv})
	river.AddWorker(workers, &EngineRebuildWorker{refresh: trackedRefreshFn(syncGraph)})
	river.AddWorker(workers, &InventoryRetirementWorker{proofs: conns, assets: inv, findings: findings})
	river.AddWorker(workers, &DanglingSweepWorker{findings: findings, assets: inv})
	addRescueOnlyWorkers(workers)
	queues := map[string]river.QueueConfig{}
	for _, name := range envelopeQueues {
		queues[name] = queueConfig(name)
		r.Queues[name] = queues[name].MaxWorkers
	}
	middleware := envelopeAdmissionMiddleware(trace, capacity, enrichwork.NewRepo(pool))
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{RescueStuckJobsAfter: capacityRescueAfter, Queues: queues, Workers: workers, Middleware: middleware, PeriodicJobs: []*river.PeriodicJob{newEnrichSweepPeriodic(0)}})
	require.NoError(t, err)
	riverCtx, stopRiver := soakRiverContext(ctx)
	defer stopRiver()
	require.NoError(t, client.Start(riverCtx))
	coalescerCtx, stopCoalescer := context.WithCancel(ctx)
	var coalescers errgroup.Group
	coalescers.Go(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("coalescer panic: %v", p)
			}
		}()
		RunCorrelateCoalescer(coalescerCtx, pool, client)
		return nil
	})
	defer func() {
		stopCtx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		require.NoError(t, client.StopAndCancel(stopCtx))
		stopCoalescer()
		require.NoError(t, coalescers.Wait())
	}()
	stopReads := envelopeReads(t, ctx, inv, findings, graph, trace, r)
	defer stopReads()
	previousFailedJobs := 0
	var changedDeadline time.Time
	recordWitness := func(audit envelopeFreshnessAudit, completed time.Time) {
		if envelopeTimelyWitness(audit, completed, changedDeadline, expectedFindings) && freshnessState.CompareAndSwap(0, 1) {
			trace.write(map[string]any{"event": "changed_factor_witness", "completed_at": completed, "deadline": changedDeadline, "audit": audit})
		}
	}
	for wave, name := range []string{"initial", "unchanged", "changed_one_percent", "partial_omission", "confirmed_deletion", "reappearance"} {
		if wave == 2 {
			producer.revision.Store(1)
		}
		if wave == 3 {
			producer.mode.Store(1)
		}
		if wave == 4 {
			producer.mode.Store(2)
		}
		if wave == 5 {
			producer.mode.Store(0)
		}
		lastWave = wave
		start := time.Now()
		if wave == 2 {
			changedDeadline = start.Add(30 * time.Minute)
			timerDone := make(chan struct{})
			timer := time.AfterFunc(time.Until(changedDeadline), func() {
				defer close(timerDone)
				if freshnessState.CompareAndSwap(0, 2) {
					trace.write(map[string]any{"event": "changed_factor_deadline", "deadline": changedDeadline, "reason": "no complete full-corpus changed-factor witness"})
					cancel()
				}
			})
			// Join an already-running callback before trace/database cleanup.
			defer func() {
				if !timer.Stop() {
					<-timerDone
				}
			}()
		}
		trace.write(map[string]any{"event": "wave_start", "wave": name})
		for _, i := range envelopeSchedule(scopes) {
			_, err = client.Insert(ctx, SyncConnectorArgs{ConnectorID: ids[i]}, nil)
			require.NoError(t, err)
		}
		// Start broad work after a quarter of scopes committed, so it reads a
		// populated inventory while other syncs remain active. On changed waves
		// wait for actual enrichment, not an artificial enrichment allocation.
		envelopeWaitOverlap(t, ctx, pool, trace, r, start, n, wave == 0 || wave == 2)
		_, err = client.Insert(ctx, CorrelateArgs{}, fullCorrelateOpts())
		require.NoError(t, err)
		require.NoError(t, syncGraph(ctx))
		envelopeDrain(t, ctx, pool, ch, trace, r)
		flushCorrelatePendingNow(t, ctx, pool, client)
		envelopeDrain(t, ctx, pool, ch, trace, r)
		if wave == 4 {
			_, err = client.Insert(ctx, InventoryRetirementArgs{}, nil)
			require.NoError(t, err)
			envelopeDrain(t, ctx, pool, ch, trace, r)
		}
		_, err = client.Insert(ctx, CorrelateArgs{}, fullCorrelateOpts())
		require.NoError(t, err)
		// Each drain returns the same cumulative terminal rows; count each job
		// once, using the final observation after all work for this wave.
		failed := envelopeDrain(t, ctx, pool, ch, trace, r)

		newFailedJobs := failed - previousFailedJobs
		require.GreaterOrEqual(t, newFailedJobs, 0, "terminal failure count must not lose prior jobs")
		previousFailedJobs = failed
		if newFailedJobs > 0 {
			r.Failures = append(r.Failures, fmt.Sprintf("%s: %d new terminal failed jobs", name, newFailedJobs))
		}
		// Final publication after concurrent writes verifies recovery/freshness;
		// its cost is retained separately from overlapping graph attempts.
		graphErr := syncGraph.Sync(ctx)
		if graphErr != nil {
			r.Failures = append(r.Failures, graphErr.Error())
		}
		r.Waves = append(r.Waves, map[string]any{"name": name, "started_at": start.UTC(), "seconds_to_drained_publication": time.Since(start).Seconds(),
			"graph_loaded_asset_count": graph.NodeCount(), "graph_path": graph.LastSyncPath(), "failed_jobs": newFailedJobs, "cumulative_failed_jobs": failed})
		trace.write(map[string]any{"event": "wave_end", "wave": name})
		func() {
			finish := trace.begin("oracle", name)
			defer finish(nil)
			verifyCtx := ch.WithQuerySettings(ctx, map[string]any{"log_comment": "envelope-output-oracle"})
			r.Waves[len(r.Waves)-1]["retained_raw_correlation_edges_to_deleted_assets"] = envelopeVerifyStream(t, verifyCtx, ch, r.Sizes, scopes, wave)
			native := envelopeVerifyNative(t, verifyCtx, graph, r.Sizes, scopes, wave, nativeBaseline)
			r.Waves[len(r.Waves)-1]["native_node_count"] = native
			if r.Dense != nil {
				require.NoError(t, envelopeVerifyDenseFindings(verifyCtx, ch, r.Sizes, scopes, wave))
			} else {
				envelopeVerifyFindings(t, verifyCtx, findings, r.Sizes, scopes, wave)
			}
			audit, auditErr := envelopeAuditFreshness(verifyCtx, ch, r.Sizes, scopes, wave, name)
			completed := time.Now().UTC()
			r.Freshness = append(r.Freshness, audit)
			require.NoError(t, auditErr)
			recordWitness(audit, completed)
			if wave >= 2 {
				feasibility, feasibilityErr := envelopeFreshnessFeasibility(verifyCtx, pool, audit, r.Waves[2]["started_at"].(time.Time).Add(30*time.Minute))
				r.Waves[len(r.Waves)-1]["enrichment_schedule_feasibility"] = feasibility
				if feasibilityErr != nil {
					r.Failures = append(r.Failures, feasibilityErr.Error())
				}
				require.NoError(t, feasibilityErr)
			}
			if r.Dense == nil {
				var enrichment soakReport
				verifySoakEnrichment(t, verifyCtx, pool, ch, findings, observed, &enrichment)
				r.Waves[len(r.Waves)-1]["verified_enrichment_scores"] = enrichment.VerifiedScores
			}
		}()
		require.Empty(t, r.Failures, "stop on a decisive failed wave")
		if os.Getenv("PERF_ENVELOPE_INITIAL_ONLY") == "1" {
			r.Scope = append(r.Scope, "explicit initial-wave-only oracle smoke; no changed/lifecycle/freshness acceptance")
			require.Equal(t, r.Freshness[len(r.Freshness)-1].Expected, r.Freshness[len(r.Freshness)-1].Matched)
			break
		}
	}
	// Do not enqueue a forced scoring sweep. Observe the real periodic/cache
	// path, with a declared bounded diagnostic wait, while reads remain active.
	if len(r.Waves) > 2 && freshnessState.Load() != 1 {
		if err := envelopeWaitFreshness(ctx, ch, r.Sizes, scopes, lastWave, changedDeadline, r, trace); err != nil {
			r.Failures = append(r.Failures, err.Error())
			require.NoError(t, err)
		}
		recordWitness(r.Freshness[len(r.Freshness)-1], time.Now().UTC())
		require.Equal(t, uint32(1), freshnessState.Load(), "freshness proof must finish inside its deadline")
	}
	trace.write(map[string]any{"event": "final_drain_start"})
	require.Zero(t, envelopeDrain(t, ctx, pool, ch, trace, r), "fresh factors alone do not prove background work completed")
	audit, auditErr := envelopeAuditFreshness(ctx, ch, r.Sizes, scopes, lastWave, "post_final_drain")
	r.Freshness = append(r.Freshness, audit)
	require.NoError(t, auditErr)
	require.Equal(t, audit.Expected, audit.Matched)
	trace.write(map[string]any{"event": "final_drain_end"})
	stopReads()
	require.Zero(t, blast.failures.Load(), "failed blast queries must not become fast unknown fallbacks")
	require.Empty(t, r.Failures)
	for kind, values := range r.Reads {
		require.Positive(t, values.Count, kind)
		require.Zero(t, values.Errors, kind)
	}
	r.Passed = true
}

func envelopeWaitOverlap(t *testing.T, ctx context.Context, pool *pgxpool.Pool, trace *envelopeTrace, report *envelopeReport, after time.Time, scopes int, needEnrichment bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		envelopeRequireRunning(t, ctx, trace, report)
		var count int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='sync_connector' AND state='completed' AND finalized_at >= $1", after).Scan(&count))
		envelopeRequireRunning(t, ctx, trace, report)
		trace.mu.Lock()
		enriching := trace.active["enrich"]
		trace.mu.Unlock()
		if count >= max(1, scopes/4) && (!needEnrichment || enriching > 0 || count >= scopes) {
			trace.write(map[string]any{"event": "overlap_trigger", "completed_scopes": count, "configured_scopes": scopes, "active_enrich": enriching, "missed_enrichment_overlap": needEnrichment && enriching == 0})
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func envelopeDrain(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ch *db.CH, trace *envelopeTrace, report *envelopeReport) int {
	t.Helper()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		envelopeRequireRunning(t, ctx, trace, report)
		rows, err := pool.Query(ctx, envelopeQueueStatesQ, envelopeQueues)
		require.NoError(t, err)
		pending, failed := 0, 0
		counts := map[string]int{}
		for rows.Next() {
			var queue, state string
			var count int
			require.NoError(t, rows.Scan(&queue, &state, &count))
			counts[queue+"/"+state] = count
			switch state {
			case "completed", "future_periodic", "priority_promoted":
			case "cancelled", "discarded":
				failed += count
			default:
				pending += count
			}
		}
		require.NoError(t, rows.Err())
		rows.Close()
		var invalidations int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&invalidations))
		counts["finding_invalidations"] = invalidations
		pending += invalidations
		var buffered int
		var age float64
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*), coalesce(extract(epoch FROM now() - min(first_seen_at)), 0)::float8 FROM correlate_pending").Scan(&buffered, &age))
		trace.write(map[string]any{"event": "queues", "counts": counts, "buffered_changed_ids": buffered, "buffer_age_seconds": age})
		if envelopeDense(ctx) != nil {
			require.Zero(t, failed, "dense diagnostic stops at a terminal failed background job")
		}
		envelopeCheckCorrelationLimit(t, ctx, pool, ch, trace, report)
		if pending == 0 && buffered == 0 {
			return failed
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func envelopeReads(t *testing.T, ctx context.Context, inv *asset.Service, findings *finding.Service, graph *graphstore.Service, trace *envelopeTrace, r *envelopeReport) func() {
	t.Helper()
	mux := http.NewServeMux()
	ah := asset.NewHandler(inv, httpsrv.AssetRiskProvider(findings))
	fh := finding.NewHandler(findings, nil)
	mux.HandleFunc("GET /api/assets", ah.List)
	mux.HandleFunc("GET /api/findings", fh.List)
	mux.HandleFunc("GET /api/findings/summary", fh.Summary)
	server := httptest.NewServer(mux)
	client := safenet.NewInternal(10 * time.Second)
	readCtx, cancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	var once sync.Once
	reads := &soakReadSamples{times: map[string][]float64{}, errors: map[string]int{}}
	var group errgroup.Group
	for _, route := range []string{"/api/assets?limit=25", "/api/findings?limit=25", "/api/findings/summary", "graph"} {
		group.Go(func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("read panic: %v", p)
				}
			}()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return nil
				case <-readCtx.Done():
					return nil
				case <-ticker.C:
				}
				start := time.Now()
				var readErr error
				if route == "graph" {
					result, e := graph.RunCypher(readCtx, "MATCH (a:Asset {id:'envelope-stable'}) RETURN a", 10, 10)
					readErr = e
					if e == nil && len(result.Nodes) != 1 {
						readErr = fmt.Errorf("stable graph node disappeared")
					}
				} else {
					req, e := http.NewRequestWithContext(readCtx, http.MethodGet, server.URL+route, nil)
					if e != nil {
						return e
					}
					response, e := client.Do(req)
					readErr = e
					if e == nil {
						_, readErr = io.Copy(io.Discard, response.Body)
						_ = response.Body.Close()
						if response.StatusCode != http.StatusOK {
							readErr = fmt.Errorf("HTTP %d", response.StatusCode)
						}
					}
				}
				if readCtx.Err() != nil {
					return nil
				}
				reads.add(route, start, readErr)
				message := ""
				if readErr != nil {
					message = readErr.Error()
				}
				trace.write(map[string]any{"event": "read", "route": route, "seconds": time.Since(start).Seconds(), "error": message})
				if readErr != nil {
					trace.readFailures.Add(1)
				}
			}
		})
	}
	return func() {
		once.Do(func() {
			trace.write(map[string]any{"event": "readers_stop_requested"})
			close(stop)
			defer cancel()
			require.NoError(t, group.Wait())
			server.Close()
			r.Reads = reads.report()
			trace.write(map[string]any{"event": "readers_stopped"})
		})
	}
}

func envelopeBootstrapRuntime(t *testing.T, ctx context.Context, app *db.CH) perfassurance.WorkerRuntime {
	t.Helper()
	admin, err := db.NewCH(ctx, os.Getenv("PERF_CLICKHOUSE_URL"), 1)
	require.NoError(t, err)
	defer admin.Close()
	manifest, bootstrapErr := perfassurance.BootstrapWorker(ctx, app, admin, perfassurance.WorkerDatabaseQueries{
		Session: `SELECT name,value FROM system.settings WHERE name IN ('max_threads','max_memory_usage','max_execution_time','max_block_size','enable_shared_storage_snapshot_in_query')`,
		Server:  `SELECT name,value FROM system.server_settings WHERE name IN ('max_server_memory_usage','max_concurrent_queries')`,
	})
	data, err := json.MarshalIndent(manifest, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(os.Getenv("PERF_ENVELOPE_DIR"), "runtime-bootstrap.json"), data, 0600))
	require.NoError(t, bootstrapErr)
	return manifest
}

// An audit's At is its start, never its proof completion. A deletion-reduced
// corpus, partial scan or later successful audit cannot establish this witness.
func envelopeTimelyWitness(a envelopeFreshnessAudit, completed, deadline time.Time, expected int) bool {
	return expected > 0 && !deadline.IsZero() && a.Wave >= 2 && a.Wave != 4 &&
		a.Complete && a.Error == "" && a.Expected == expected && a.Matched == expected &&
		a.Missing == 0 && a.Stale == 0 && !a.At.Before(deadline.Add(-30*time.Minute)) && !completed.Before(a.At) && !completed.After(deadline)
}

func TestEnvelopeTimelyWitness(t *testing.T) {
	deadline := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC)
	base := envelopeFreshnessAudit{Wave: 2, At: deadline.Add(-time.Minute), Expected: 20000000, Matched: 20000000, Complete: true}
	for _, tc := range []struct {
		name      string
		change    func(*envelopeFreshnessAudit)
		completed time.Time
		want      bool
	}{
		{"timely", func(*envelopeFreshnessAudit) {}, deadline.Add(-time.Second), true},
		{"at deadline", func(*envelopeFreshnessAudit) {}, deadline, true},
		{"audit predates change", func(a *envelopeFreshnessAudit) { a.At = deadline.Add(-31 * time.Minute) }, deadline, false},
		{"completion predates audit", func(*envelopeFreshnessAudit) {}, deadline.Add(-2 * time.Minute), false},
		{"late despite early start", func(*envelopeFreshnessAudit) {}, deadline.Add(time.Nanosecond), false},
		{"partial", func(a *envelopeFreshnessAudit) { a.Complete = false }, deadline, false},
		{"deletion reduced", func(a *envelopeFreshnessAudit) { a.Wave = 4; a.Expected--; a.Matched-- }, deadline, false},
		{"deletion full", func(a *envelopeFreshnessAudit) { a.Wave = 4 }, deadline, false},
		{"wrong expected", func(a *envelopeFreshnessAudit) { a.Expected-- }, deadline, false},
		{"missing", func(a *envelopeFreshnessAudit) { a.Missing = 1; a.Matched-- }, deadline, false},
		{"stale", func(a *envelopeFreshnessAudit) { a.Stale = 1; a.Matched-- }, deadline, false},
		{"error", func(a *envelopeFreshnessAudit) { a.Error = "cancelled" }, deadline, false},
		{"unchanged", func(a *envelopeFreshnessAudit) { a.Wave = 1 }, deadline, false},
		{"reappearance", func(a *envelopeFreshnessAudit) { a.Wave = 5 }, deadline, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := base
			tc.change(&a)
			require.Equal(t, tc.want, envelopeTimelyWitness(a, tc.completed, deadline, 20000000))
		})
	}
}

func envelopeCorrelationRules() []correlate.Rule {
	return []correlate.Rule{
		correlate.DNSPointsTo{}, correlate.IAMCanAssume{}, correlate.GCPImpersonation{}, correlate.EC2InstanceProfile{}, correlate.ExecutesAs{}, correlate.DeploysTo{},
		correlate.K8sManifestOwnership{}, correlate.TFOwnership{}, correlate.DeclaredIdentityOwnership{}, correlate.ImageOwnership{}, correlate.SecurityGroupAllows{},
		correlate.SharedSecurityGroup{}, correlate.GCPFirewallApplies{}, correlate.GCPFirewallReachability{}, correlate.K8sServiceTargets{}, correlate.InternetReachability{},
		correlate.FederationTrust{}, correlate.GCPWorkloadIdentity{}, correlate.IRSATrust{}, correlate.K8sPodServiceAccount{}, &correlate.CIAccess{}, correlate.IAMEffectivePermissions{},
		correlate.SecretAccess{}, correlate.DataClassification{}, correlate.HumanIdentityFederation{}}
}

// envelopeGraphContext gives enrichment the graph inputs the worker reads in
// production (cmd/graph engineGraphCtx), without its ClickHouse fallback: a
// node the graph does not hold is unmeasured, so the last value carries forward.
type envelopeGraphContext struct{ graph *graphstore.Service }

func (g envelopeGraphContext) signals(ctx context.Context, id string) (graphstore.NodeSignals, error) {
	if !g.graph.Ready() {
		return graphstore.NodeSignals{}, graphstore.ErrEngineUnavailable
	}
	sig, err := g.graph.TryNodeSignals(ctx, id)
	if err == nil && sig.InternetHops == graphstore.ReachUnknown {
		err = fmt.Errorf("envelope graph context: %s is not a loaded node", id)
	}
	return sig, err
}

func (g envelopeGraphContext) IsExposedEdge(ctx context.Context, id string) (bool, error) {
	sig, err := g.signals(ctx, id)
	return sig.Exposed, err
}

func (g envelopeGraphContext) PrivescBucket(ctx context.Context, id string) (string, error) {
	sig, err := g.signals(ctx, id)
	return enrichcache.PrivescBucketFor(sig.PrivescCount), err
}

func (g envelopeGraphContext) InternetHops(ctx context.Context, id string) (int, bool, error) {
	sig, err := g.signals(ctx, id)
	return sig.InternetHops, err == nil, nil
}

func (g envelopeGraphContext) SignalGeneration() (uint64, bool) { return g.graph.SignalGeneration() }

func (g envelopeGraphContext) TakeSignalDelta(since uint64) ([]string, uint64, bool) {
	return g.graph.TakeSignalDelta(since)
}

type envelopeLoadSetMarker struct{ svc *loadset.Service }

func (m envelopeLoadSetMarker) LoadSetState(ctx context.Context) (uint64, bool, time.Time, error) {
	st, err := m.svc.State(ctx)
	return st.Version, st.WritesOpen, st.ReadAt, err
}
