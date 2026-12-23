package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/riverqueue/river"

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
	if err := w.engine.Sync(worklimit.WithLatestStart(ctx, latestStart)); err != nil {
		if errors.Is(err, worklimit.ErrDeferred) {
			// The admission window expired or memory headroom is short. Neither ran
			// the build, so neither spends an attempt.
			return river.JobSnooze(worklimit.RetryAfter)
		}
		return fmt.Errorf("EngineRebuildWorker: %w", err)
	}
	logger.Info().Dur("elapsed", time.Since(start)).Msg("in-memory graph rebuilt after correlation")
	if job != nil && job.Args.RefreshID != 0 {
		return river.RecordOutput(ctx, "worker_graph_ready")
	}
	return nil
}
