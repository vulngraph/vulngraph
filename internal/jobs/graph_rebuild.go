package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// EngineRebuildArgs triggers an immediate in-memory graph rebuild from ClickHouse.
// CorrelateWorker enqueues it after every completed full correlation sweep.
// Apart from the syncs the worker runs at boot (the initial load, its retry
// loop and the refresh after a snapshot warm start), that enqueue is what
// rebuilds the worker's graph: the worker has no periodic graph engine sync. The
// graph lives only in the worker; serve reads it over the worker RPC.
type EngineRebuildArgs struct {
	RefreshID int64 `json:"refresh_id,omitempty"`
}

func (EngineRebuildArgs) Kind() string { return "graph_rebuild" }

// InsertOpts runs on the dedicated graph queue and deduplicates: if a rebuild
// is already pending/running, skip the insert so a burst of correlate
// completions never stacks up multiple identical rebuilds.
//
// It does not run on the correlate queue, which has one worker and sits near
// saturation — there the rebuild that makes topology changes visible to every
// graph query would wait behind whatever correlate backlog had piled up. See
// queueGraph.
//
// MaxAttempts is 2 because uniqueStates includes retryable: under River's default
// 25 a failing rebuild would sit retryable for days, and every rebuild request in
// that time would be dropped as its duplicate. The next correlate re-requests it.
func (a EngineRebuildArgs) InsertOpts() river.InsertOpts {
	if a.RefreshID != 0 {
		// A running rebuild may have taken its snapshot before this correlation finished.
		return river.InsertOpts{Queue: queueGraph, MaxAttempts: 2}
	}
	return river.InsertOpts{
		Queue:       queueGraph,
		MaxAttempts: 2,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: uniqueStates,
		},
	}
}

// EngineRebuildWorker executes an in-memory graph rebuild synchronously. It delegates
// to the EngineSyncer closure (same path used by CorrelateWorker), so the rebuild
// logic lives in one place.
type EngineRebuildWorker struct {
	river.WorkerDefaults[EngineRebuildArgs]
	engine EngineSyncer // nil disables the worker (guard in Work)
	// engineState tells an empty graph from a built one; nil is read as unknown.
	engineState EngineState
	metrics     *obs.Metrics   // nil = graph visibility not measured
	runs        changeRunStore // nil = graph visibility not measured
}

func (w *EngineRebuildWorker) engineNeedsBuild() bool { return engineStateNeedsBuild(w.engineState) }

// visibleFrom is when the rebuild read the load-set marker: writes that
// landed before it are in the graph it left, including the ones that landed
// while it waited for admission. Without a reading, the job's start, which
// can only count fewer runs visible, never more.
func (w *EngineRebuildWorker) visibleFrom(start time.Time) time.Time {
	if w.engineState == nil {
		return start
	}
	if at := w.engineState.SyncReadAt(); at.After(start) {
		return at
	}
	return start
}

// The job's budget is split so that waiting for admission cannot use up the
// time the build needs. graphAdmission outlasts the longest light job (a disk
// scan volume, 90 minutes) plus slack, so once the graph phase holds its place
// in line the drain it waits for finishes inside the window.
// TestGraphAdmissionOutlastsEveryLightJob keeps it so. graphExecution is the
// build itself: the ClickHouse read, graph insert and BFS typically take 2-4
// minutes.
const (
	graphAdmission = diskScanVolumeTimeout + longJobAdmissionSlack
	graphExecution = 10 * time.Minute
)

func (w *EngineRebuildWorker) Timeout(_ *river.Job[EngineRebuildArgs]) time.Duration {
	return graphAdmission + graphExecution
}

func (w *EngineRebuildWorker) Work(ctx context.Context, job *river.Job[EngineRebuildArgs]) error {
	if w.engine == nil {
		if job != nil && job.Args.RefreshID != 0 {
			return river.RecordOutput(ctx, "graph_disabled")
		}
		return nil // The graph engine not configured in this deployment
	}
	start := time.Now()
	logger := log.FromContext(ctx)
	// Admission happens inside Sync, outside the capacity middleware, so the
	// admission bound is set here. It is measured back from the job's own
	// deadline so a build admitted at the bound keeps all of graphExecution.
	latestStart := start.Add(graphAdmission)
	if deadline, ok := ctx.Deadline(); ok {
		latestStart = deadline.Add(-graphExecution)
	}
	syncCtx := worklimit.WithLatestStart(ctx, latestStart)
	if w.engineNeedsBuild() {
		// With nothing built there is no graph to serve, so the build goes ahead
		// of waiting feed refreshes instead of expiring behind them.
		syncCtx = worklimit.WithAdmissionPriority(syncCtx)
	}
	if err := w.engine.Sync(syncCtx); err != nil {
		if errors.Is(err, worklimit.ErrNoHeadroom) {
			// Refused after the load-set read, or cancelled by memory pressure. A
			// snooze would repeat the read forever, so this must spend an attempt.
			// The capacity middleware snoozes anything wrapping ErrDeferred, so
			// the cause is formatted, not wrapped.
			return fmt.Errorf("EngineRebuildWorker: %v", err)
		}
		if errors.Is(err, worklimit.ErrDeferred) {
			// The admission window expired before the build started, or telemetry
			// is stale, or memory is being reclaimed, or the one-minute cooldown
			// after a headroom refusal has not passed. None of these ran the
			// build, and each clears within a bounded time.
			return river.JobSnooze(worklimit.RetryAfter)
		}
		return fmt.Errorf("EngineRebuildWorker: %w", err)
	}
	logger.Info().Dur("elapsed", time.Since(start)).Msg("in-memory graph rebuilt after correlation")
	if w.runs != nil {
		visibleFrom := w.visibleFrom(start)
		observeRunsReached(ctx, w.metrics, obs.ChangeStageGraphVisible, time.Now(), func(ctx context.Context) ([]changeRun, error) {
			return w.runs.Visible(ctx, visibleFrom)
		})
	}
	if job != nil && job.Args.RefreshID != 0 {
		return river.RecordOutput(ctx, "worker_graph_ready")
	}
	return nil
}
