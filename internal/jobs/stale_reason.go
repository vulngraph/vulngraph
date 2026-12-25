package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/app/llmusage"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// staleReasonInterval paces the re-decide of plans decided under an older
	// reasoning logic version.
	staleReasonInterval = time.Hour
	// staleReasonMaxPerRun bounds the decisions one run queues.
	staleReasonMaxPerRun = 200
	// staleReasonScan is how many stale plans one run reads, oldest first. It
	// is wider than staleReasonMaxPerRun so plans the worker would refuse
	// (resolved, suppressed, below the threshold), which stay stale, do not
	// fill the window and starve the ones it would decide.
	staleReasonScan = 2000
)

// StaleReasonSweepArgs queues a fresh decision for the findings whose cached
// plan was decided under an older reasoning logic version. A finding whose
// inputs never change is never re-decided by enrichment, so without this a
// plan nobody reads outlives every version bump.
type StaleReasonSweepArgs struct{}

func (StaleReasonSweepArgs) Kind() string { return "stale_reason_sweep" }

// InsertOpts: the respond lane, beside the decisions it queues; unique, so a
// run that overlaps the next tick is not doubled. MaxAttempts 2: the next
// hourly tick is the real retry.
func (StaleReasonSweepArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueRespond, 2)
}

// StaleReasoning lists the findings whose cached plan is stale, oldest
// decision first. *reasoncache.Service implements it.
type StaleReasoning interface {
	ListStale(ctx context.Context, limit int) ([]string, error)
}

// LLMBudget says whether a call for a purpose would be admitted now.
// *llmusage.Service implements it.
type LLMBudget interface {
	Admits(ctx context.Context, p llmusage.Purpose) error
}

// decideQueue is the slice of the River client the sweep inserts through.
type decideQueue interface {
	jobLister
	Insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// StaleReasonSweepWorker queues DecideArgs for at most staleReasonMaxPerRun
// stale plans per run, oldest first, only for findings the decide worker
// would accept (RespondWorker.current: not resolved, suppressed, alert-only
// or below the reasoning threshold), only with an LLM configured, only while
// the reasoning budget has headroom, and never past respondQueueMax.
type StaleReasonSweepWorker struct {
	river.WorkerDefaults[StaleReasonSweepArgs]
	stale     StaleReasoning
	decide    *RespondWorker // its current() is the one acceptance rule
	budget    LLMBudget      // nil: no budget configured, nothing to check
	reasoning bool           // an LLM is configured
	queue     func(ctx context.Context) (decideQueue, error)
}

func (w *StaleReasonSweepWorker) Timeout(_ *river.Job[StaleReasonSweepArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *StaleReasonSweepWorker) Work(ctx context.Context, _ *river.Job[StaleReasonSweepArgs]) error {
	logger := log.FromContext(ctx)
	if !w.reasoning || w.stale == nil || w.decide == nil {
		return nil // no LLM, nothing can be decided again
	}
	if w.budget != nil {
		if err := w.budget.Admits(ctx, llmusage.PurposeReason); err != nil {
			logger.Info().Err(err).Msg("stale_reason_sweep: reasoning budget has no headroom; nothing queued")
			return nil
		}
	}
	q, err := w.queue(ctx)
	if err != nil {
		return fmt.Errorf("stale_reason_sweep: %w", err)
	}
	depth, err := respondQueueDepth(ctx, q)
	if err != nil {
		return fmt.Errorf("stale_reason_sweep: %w", err)
	}
	room := min(staleReasonMaxPerRun, respondQueueMax-depth)
	if room <= 0 {
		logger.Info().Int("queue_depth", depth).Msg("stale_reason_sweep: respond queue full; nothing queued")
		return nil
	}
	ids, err := w.stale.ListStale(ctx, staleReasonScan)
	if err != nil {
		return fmt.Errorf("stale_reason_sweep: %w", err)
	}
	queued, skipped := 0, 0
	for _, id := range ids {
		if queued >= room {
			break
		}
		f, skip, err := w.decide.current(ctx, id)
		if err != nil {
			return fmt.Errorf("stale_reason_sweep: %w", err)
		}
		if skip != "" {
			skipped++
			continue
		}
		if _, err := q.Insert(ctx, DecideArgs{Finding: f}, nil); err != nil {
			return fmt.Errorf("stale_reason_sweep: queue %s: %w", id, err)
		}
		queued++
	}
	logger.Info().Int("stale_read", len(ids)).Int("queued", queued).Int("not_decidable", skipped).
		Msg("stale_reason_sweep: queued fresh decisions for stale plans")
	return nil
}

// riverDecideQueue is the River client the running job belongs to.
func riverDecideQueue(ctx context.Context) (decideQueue, error) {
	c, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return nil, fmt.Errorf("riverDecideQueue: %w", err)
	}
	return c, nil
}
