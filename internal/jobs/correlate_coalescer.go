package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Inspect pending invalidations every five seconds. While the analysis lane
// is busy, share one bounded union instead of queuing another global replay.
const correlateCoalesceInterval = 5 * time.Second

// Hold a partial batch until no sync has added to it for two ticks. Each
// partial is exclusive in the worker's admission controller, so flushing on
// every idle tick stalls a sync wave behind a stream of tiny jobs. The cost is
// latency for an isolated change: 10–15 s to enqueue instead of at most 5 s.
const correlateCoalesceQuiet = 2 * correlateCoalesceInterval

// Persist a partial after one minute even if changes keep arriving or the
// lane stays busy, so a sustained wave yields about one job per minute. This
// bounds admission delay, not queue completion or source freshness.
const correlateCoalesceMaxWait = time.Minute

// correlateCoalesceFlushTimeout bounds one flush: its transaction, the queue
// checks and the insert. A flush cut short rolls back and leaves its rows
// pending for the next one.
const correlateCoalesceFlushTimeout = 10 * time.Second

// correlatePendingStats is one read of correlate_pending, every time on the
// database's clock so processes with skewed clocks agree.
type correlatePendingStats struct {
	rows    int
	bytes   int       // JSON-escaped argument charge (correlateIDBytes)
	oldest  time.Time // earliest first_seen_at: the batch age
	lastAdd time.Time // latest last_seen_at: the quiet period
	now     time.Time
}

// overflows reports whether the pending ids are more than one partial can
// carry, so they promote to a full follow-up.
func (s correlatePendingStats) overflows() bool {
	return s.rows > maxPartialCorrelateIDs || s.bytes+32 > maxPartialCorrelateBytes
}

// settling reports whether a partial batch should keep collecting: changes
// arrived within the quiet period and none has waited the maximum. A batch
// at the size threshold, or past it, never settles.
func (s correlatePendingStats) settling() bool {
	if s.rows == 0 || s.rows >= maxPartialCorrelateIDs || s.overflows() {
		return false
	}
	return s.now.Sub(s.lastAdd) < correlateCoalesceQuiet && s.now.Sub(s.oldest) < correlateCoalesceMaxWait
}

// correlateFlushAction is what one flush does with the ids it claimed.
type correlateFlushAction int

const (
	flushHold    correlateFlushAction = iota // roll the claim back and keep collecting
	flushDrop                                // a pending full sweep covers the claimed ids
	flushPartial                             // one partial correlate over the claimed ids
	flushFull                                // one full follow-up replaces them
)

func (a correlateFlushAction) String() string {
	switch a {
	case flushDrop:
		return "covered_by_pending_full"
	case flushPartial:
		return "partial"
	case flushFull:
		return "full"
	default:
		return "hold"
	}
}

// planCorrelateFlush decides what to do with claimed, given the pending stats
// and the correlate lane. A pending full job can cover writes committed before
// this lookup; a RUNNING full job may already have captured its source and
// must never absorb them. An error means the lane is unknown: the caller rolls
// the claim back, so nothing is lost and the next tick asks again.
func planCorrelateFlush(ctx context.Context, s correlatePendingStats, claimed []string, lister jobLister) (correlateFlushAction, error) {
	full := s.overflows() || claimOverflows(claimed)
	if !full {
		depth, err := correlateQueueDepth(ctx, lister)
		if err != nil {
			return flushHold, err
		}
		full = depth >= correlateQueueMax
		if depth > 0 && !full {
			covered, err := pendingFullCorrelate(ctx, lister)
			if err != nil {
				return flushHold, err
			}
			if covered {
				return flushDrop, nil
			}
			if s.now.Sub(s.oldest) < correlateCoalesceMaxWait {
				return flushHold, nil
			}
		}
	}
	if !full {
		return flushPartial, nil
	}
	covered, err := pendingFullCorrelate(ctx, lister)
	if err != nil {
		return flushHold, err
	}
	if covered {
		return flushDrop, nil
	}
	return flushFull, nil
}

// claimOverflows applies the partial's size limits to the ids actually
// claimed, which can differ from the stats read by concurrent writes.
func claimOverflows(ids []string) bool {
	return validateCorrelateIDs(ids) != nil
}

// correlateClient is the part of *river.Client[pgx.Tx] the coalescer uses:
// the lane checks and the enqueue inside the claim's transaction.
type correlateClient interface {
	jobLister
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// jobInserter is the one river.Client method the boot correlate and the AWS
// rule-event receiver need beyond jobLister.
type jobInserter interface {
	Insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

func pendingFullCorrelate(ctx context.Context, lister jobLister) (bool, error) {
	pending := []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateScheduled, rivertype.JobStateRetryable}
	jobs, err := lister.JobList(ctx, river.NewJobListParams().Queues(queueCorrelate).Kinds(CorrelateArgs{}.Kind()).States(pending...).First(correlateQueueMax+1))
	if err != nil {
		return false, fmt.Errorf("find pending correlate follow-up: %w", err)
	}
	for _, job := range jobs.Jobs {
		// Recheck even for adapters that return more states than requested.
		if job == nil {
			return false, fmt.Errorf("find pending correlate: nil job")
		}
		if job.State == rivertype.JobStateRunning {
			continue
		}
		var args CorrelateArgs
		if err := json.Unmarshal(job.EncodedArgs, &args); err != nil {
			return false, fmt.Errorf("decode pending correlate: %w", err)
		}
		if len(args.ChangedIDs) == 0 {
			return true, nil
		}
	}
	return false, nil
}

// RunCorrelateCoalescer turns the invalidations sync completions recorded in
// correlate_pending into partial correlates until ctx is cancelled. It ticks
// every correlateCoalesceInterval; each tick is one flush transaction.
//
// Only the River-electable (control) process runs it, and the drain lock lets
// one flush run at a time even when two control processes overlap during a
// deploy. Nothing is buffered in process: a sync finishing inside the
// shutdown grace window writes its rows to Postgres, a flush cut short rolls
// back, and the next coalescer, here or in the replacement process, drains
// what is left. So shutdown needs no final flush.
func RunCorrelateCoalescer(ctx context.Context, pool *pgxpool.Pool, client correlateClient) {
	runCorrelateCoalescer(ctx, newCorrelatePendingRepo(pool), client)
}

func runCorrelateCoalescer(ctx context.Context, repo *correlatePendingRepo, client correlateClient) {
	ticker := time.NewTicker(correlateCoalesceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flushCtx, cancel := context.WithTimeout(ctx, correlateCoalesceFlushTimeout)
			err := repo.flush(flushCtx, client)
			cancel()
			if err != nil && ctx.Err() == nil {
				log.FromContext(ctx).Error().Err(err).Msg("correlate coalescer: flush failed; invalidations stay pending")
			}
		}
	}
}

// Conservative upper bound for JSON argument escaping and separators.
func correlateIDBytes(id string) int { return 6*len(id) + 3 }

func validateCorrelateIDs(ids []string) error {
	if len(ids) > maxPartialCorrelateIDs {
		return fmt.Errorf("partial correlate: %d IDs exceed work unit limit", len(ids))
	}
	bytes := 32
	for _, id := range ids {
		bytes += correlateIDBytes(id)
	}
	if bytes > maxPartialCorrelateBytes {
		return fmt.Errorf("partial correlate: escaped argument charge %d exceeds limit", bytes)
	}
	return nil
}
