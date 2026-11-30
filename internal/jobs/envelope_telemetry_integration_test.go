//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type envelopeTrace struct {
	mu                  sync.Mutex
	file                *os.File
	active              map[string]int
	peak                map[string]int
	err                 error
	aggregateEnrichment bool
	enrichCompleted     uint64
	enrichErrors        uint64
	enrichSeconds       float64
	readFailures        atomic.Int64
}

func (r *envelopeTrace) write(v map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v["at"] = time.Now().UTC()
	if err := json.NewEncoder(r.file).Encode(v); err != nil && r.err == nil {
		r.err = err
	}
}

func (r *envelopeTrace) begin(kind, id string) func(error) {
	start := time.Now()
	r.mu.Lock()
	r.active[kind]++
	r.peak[kind] = max(r.peak[kind], r.active[kind])
	r.mu.Unlock()
	aggregate := r.aggregateEnrichment && kind == "enrich"
	if !aggregate {
		r.write(map[string]any{"event": "start", "kind": kind, "id": id})
	}
	return func(err error) {
		r.mu.Lock()
		r.active[kind]--
		if aggregate {
			r.enrichCompleted++
			r.enrichSeconds += time.Since(start).Seconds()
			if err != nil {
				r.enrichErrors++
			}
		}
		r.mu.Unlock()
		if aggregate && err == nil {
			return
		}
		message := ""
		if err != nil {
			message = err.Error()
		}
		r.write(map[string]any{"event": "end", "kind": kind, "id": id, "seconds": time.Since(start).Seconds(), "error": message})
	}
}

func (r *envelopeTrace) sample(ctx context.Context) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m) // no forced collection: preserve live workload pressure
		files := map[string]string{}
		for _, name := range []string{"/proc/self/status", "/proc/self/io", "/proc/meminfo", "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory.swap.current", "/sys/fs/cgroup/memory.swap.max", "/sys/fs/cgroup/memory.swap.peak", "/sys/fs/cgroup/memory.swap.events", "/sys/fs/cgroup/memory.events", "/sys/fs/cgroup/memory.stat", "/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/io.stat"} {
			b, err := os.ReadFile(name)
			if err != nil {
				return fmt.Errorf("sample %s: %w", name, err)
			}
			files[name] = string(b)
		}
		temp, err := envelopeTempUsage(os.TempDir())
		if err != nil {
			return err
		}
		r.mu.Lock()
		active := map[string]int{}
		for k, v := range r.active {
			active[k] = v
		}
		enrichment := map[string]any{"completed": r.enrichCompleted, "errors": r.enrichErrors, "callback_seconds_sum": r.enrichSeconds}
		r.mu.Unlock()
		r.write(map[string]any{"event": "sample", "active": active, "go_heap_alloc_bytes": m.HeapAlloc,
			"aggregate_enrichment_callbacks": enrichment,
			"go_heap_inuse_bytes":            m.HeapInuse, "go_sys_bytes": m.Sys, "go_gc_count": m.NumGC, "go_total_alloc_bytes": m.TotalAlloc, "files": files,
			"temporary_files": temp})
	}
}

func (r *envelopeTrace) ObserveCorrelateView(rows, limit int) {
	r.write(map[string]any{"event": "correlation_view", "relevant_rows_loaded": rows, "row_limit_zero_means_byte_budgets": limit})
}

func (r *envelopeTrace) ObserveStagedView(stats correlate.StagedViewStats) {
	r.write(map[string]any{"event": "correlation_staged_cost", "stats": stats})
}

func (r *envelopeTrace) ObserveLadybugSync(path string, seconds float64) {
	r.write(map[string]any{"event": "graph_path", "path": path, "seconds": seconds})
}
func (r *envelopeTrace) ObserveLadybugPhase(phase string, seconds float64) {
	r.write(map[string]any{"event": "graph_phase_end", "phase": phase, "seconds": seconds})
}

type envelopeSyncWorker struct {
	*SyncWorker
	trace *envelopeTrace
}

func (w *envelopeSyncWorker) Work(ctx context.Context, job *river.Job[SyncConnectorArgs]) error {
	finish := w.trace.begin("sync", job.Args.ConnectorID)
	err := w.SyncWorker.Work(ctx, job)
	finish(err)
	return err
}

type envelopeCorrelator struct {
	*correlate.Service
	trace *envelopeTrace
}

func (c *envelopeCorrelator) Correlate(ctx context.Context) (int, error) {
	finish := c.trace.begin("correlation_full", "")
	n, err := c.Service.Correlate(ctx)
	finish(err)
	return n, err
}
func (c *envelopeCorrelator) PartialCorrelate(ctx context.Context, ids []string) (int, error) {
	finish := c.trace.begin("correlation_partial", "")
	n, err := c.Service.PartialCorrelate(ctx, ids)
	finish(err)
	return n, err
}

type envelopeEnricher struct {
	*soakEnricher
	trace *envelopeTrace
}

func (e *envelopeEnricher) Enrich(ctx context.Context, f finding.Finding) (enrich.Score, error) {
	finish := e.trace.begin("enrich", f.ID)
	score, err := e.soakEnricher.Enrich(ctx, f)
	finish(err)
	return score, err
}

func (e *envelopeEnricher) EnrichBatch(ctx context.Context, rows []finding.Finding) ([]enrich.Score, error) {
	finish := e.trace.begin("enrich", "batch")
	scores, err := e.soakEnricher.EnrichBatch(ctx, rows)
	finish(err)
	e.trace.write(map[string]any{"event": "enrich_batch_result", "findings": len(rows), "success": err == nil})
	return scores, err
}

// Instrument both sides of the real admission middleware. River owns fetch,
// so this duration uses one worker monotonic clock and excludes dispatch.
func envelopeAdmissionMiddleware(trace *envelopeTrace, controller *worklimit.Controller, pending *enrichwork.Repo) []rivertype.Middleware {
	middleware := []rivertype.Middleware{&envelopeWaitMiddleware{trace: trace}, newCapacityMiddleware(controller), &envelopeWaitMiddleware{inside: true}}
	return append(middleware, WorkerMiddleware(nil, nil, pending)...)
}

type envelopeWaitKey struct{}
type envelopeWaitAttempt struct {
	id       int64
	kind     string
	start    time.Time
	wait     time.Duration
	admitted bool
}

type envelopeWaitMiddleware struct {
	river.MiddlewareDefaults
	trace  *envelopeTrace
	inside bool
}

func (m envelopeWaitMiddleware) Work(ctx context.Context, job *rivertype.JobRow, inner func(context.Context) error) error {
	if m.inside {
		if sample, ok := ctx.Value(envelopeWaitKey{}).(*envelopeWaitAttempt); ok {
			sample.wait = time.Since(sample.start)
			sample.admitted = true
		}
		return inner(ctx)
	}
	sample := &envelopeWaitAttempt{id: job.ID, kind: job.Kind, start: time.Now()}
	err := inner(context.WithValue(ctx, envelopeWaitKey{}, sample))
	if _, managed := capacityClass(job.Kind); managed {
		if !sample.admitted {
			sample.wait = time.Since(sample.start)
		}
		m.trace.write(map[string]any{"event": "admission_wait", "job_id": job.ID, "kind": job.Kind,
			"wait_seconds": sample.wait.Seconds(), "entered": sample.admitted, "deadline_error": errors.Is(err, context.DeadlineExceeded)})
	}
	return err
}

// Graph admission occurs inside the graph service, including direct builds
// outside River. Keep those builds separate from queued rebuild attempts.
type envelopeGraphCapacity struct {
	*worklimit.Controller
	trace *envelopeTrace
}

func (c envelopeGraphCapacity) Run(ctx context.Context, class worklimit.Class, work func(context.Context) error) error {
	start := time.Now()
	var waited time.Duration
	entered := false
	err := c.Controller.Run(ctx, class, func(ctx context.Context) error {
		waited, entered = time.Since(start), true
		return work(ctx)
	})
	if !entered {
		waited = time.Since(start)
	}
	kind, id := "direct_graph", int64(0)
	if attempt, ok := ctx.Value(envelopeWaitKey{}).(*envelopeWaitAttempt); ok {
		kind, id = attempt.kind, attempt.id
	}
	c.trace.write(map[string]any{"event": "admission_wait", "kind": kind, "job_id": id, "wait_seconds": waited.Seconds(),
		"entered": entered, "deadline_error": errors.Is(err, context.DeadlineExceeded)})
	return err
}
