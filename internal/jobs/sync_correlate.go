// Partial-correlate enqueueing for the sync worker: after a sweep writes
// changed assets, this triggers a targeted correlate instead of waiting for the
// 30-min full sweep, backpressured against the correlate queue's own depth.
// Kept out of sync.go, under the file-length ceiling, as its own cohesive unit
// alongside the deletion-scoping code in sync_deletion_scope.go.
//
// The enqueue itself is a correlate_pending upsert, not an Insert — see
// correlate_coalescer.go, which owns the flush.
package jobs

import (
	"context"
	"fmt"

	"github.com/riverqueue/river"
)

// An analysis work unit can share one complete context across many changes.
// The repository separately limits each seed query to 200 IDs. The byte bound
// is a conservative JSON-escaped argument charge, not decoded asset memory.
const maxPartialCorrelateIDs = 10_000
const maxPartialCorrelateBytes = 1 << 20

// correlateQueueMax caps queued jobs, not proportional work. Refused or lost
// enqueues require a successful later full sweep; elapsed time is not coverage.
const correlateQueueMax = 500

// correlateQueueDepth measures the correlate backlog, capped at
// correlateQueueMax+1 (deeper than the cap all reads the same).
func correlateQueueDepth(ctx context.Context, client jobLister) (int, error) {
	list, err := client.JobList(ctx, river.NewJobListParams().Queues(queueCorrelate).
		States(uniqueStates...).First(correlateQueueMax+1))
	if err != nil {
		return 0, fmt.Errorf("correlateQueueDepth: %w", err)
	}
	return len(list.Jobs), nil
}

// enqueuePartialCorrelate records the given changed asset IDs in
// correlate_pending instead of enqueueing a River job directly. A burst of
// connector syncs completing together each call this; the coalescer
// (correlate_coalescer.go) batches all of them into one CorrelateArgs job
// covering the union of changed IDs per burst (see correlateCoalesceQuiet),
// rather than one job per sync completion landing on the single-worker
// correlate queue. run is the sync run and its change origin, for the
// partial's log and latency.
//
// The write runs on a context detached from the job's, bounded by
// correlatePendingWriteTimeout: the sync's own writes have already landed,
// and a sync finishing inside the shutdown grace window must still record
// what it changed. The domain writes are ClickHouse, so a crash between them
// and this write loses the invalidation; the full correlate sweep is the
// backstop (ADR 002).
func (w *SyncWorker) enqueuePartialCorrelate(ctx context.Context, changedIDs []string, run changeRun) error {
	if w.pending == nil || len(changedIDs) == 0 {
		return nil
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), correlatePendingWriteTimeout)
	defer cancel()
	if err := w.pending.Add(writeCtx, changedIDs, run); err != nil {
		return fmt.Errorf("enqueuePartialCorrelate: %w", err)
	}
	return nil
}
