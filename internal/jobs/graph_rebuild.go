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

// EngineRebuildArgs is the graph_rebuild job. Graph engines no longer rebuild
// on it: a correlate sweep increments the graph_refresh_requests counter and
// every engine pulls (EngineRefresher). Two uses remain:
//
//   - An untracked job (RefreshID 0) is a no-op, registered for one release so
//     jobs enqueued before the upgrade drain instead of failing.
//   - A tracked resource refresh's worker_graph stage (RefreshID set) records a
//     request and waits for this process's engine to sync after it, then
//     records worker_graph_ready; resource_refresh.go reads that output.
type EngineRebuildArgs struct {
	RefreshID int64 `json:"refresh_id,omitempty"`
}

func (EngineRebuildArgs) Kind() string { return "graph_rebuild" }

// InsertOpts runs on the dedicated graph queue, which only a process holding
// the graph consumes, so a tracked stage waits on an engine that can serve it.
// The untracked form is no longer inserted; its options are kept for the jobs
// still queued. MaxAttempts is 2: the resource refresh reports a failed stage
// rather than retrying it for days.
func (a EngineRebuildArgs) InsertOpts() river.InsertOpts {
	if a.RefreshID != 0 {
		// Never deduplicated: each tracked refresh waits for its own sync.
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

// TrackedEngineRefresh is a refresh a caller waits for. *EngineRefresher
// implements it.
type TrackedEngineRefresh interface {
	RequestAndWait(ctx context.Context) error
}

// EngineRebuildWorker runs the graph_rebuild job (see EngineRebuildArgs).
type EngineRebuildWorker struct {
	river.WorkerDefaults[EngineRebuildArgs]
	refresh TrackedEngineRefresh // nil: this process holds no graph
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
	if job == nil || job.Args.RefreshID == 0 {
		return nil // enqueued before engines pulled their rebuilds
	}
	if w.refresh == nil {
		return river.RecordOutput(ctx, "graph_disabled")
	}
	start := time.Now()
	if err := w.refresh.RequestAndWait(ctx); err != nil {
		if errors.Is(err, ErrReplicasUnconfirmed) {
			// This engine built it; not every replica confirmed. Unknown is
			// not ready: the refresh reads "unconfirmed".
			log.FromContext(ctx).Warn().Err(err).Msg("tracked resource refresh: graph replicas unconfirmed")
			return river.RecordOutput(ctx, "graph_replicas_unconfirmed")
		}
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
	log.FromContext(ctx).Info().Dur("elapsed", time.Since(start)).Msg("in-memory graph refreshed for a tracked resource refresh")
	return river.RecordOutput(ctx, "worker_graph_ready")
}
