package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/app/llmusage"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// staleReasonInterval paces the re-decide of plans decided under an older
	// reasoning logic version.
	staleReasonInterval = 15 * time.Minute
	// staleReasonMaxPerRun bounds the decisions one run queues for plans no
	// governor is waiting on (200 an hour).
	staleReasonMaxPerRun = 50
	// staleReasonPendingMaxPerRun bounds the queue cards one run queues (800
	// an hour). A card cannot be approved until it is decided again
	// (govern.ErrStalePlan), so after a LogicVersion bump the queue's cards
	// are decided first, within hours, not over a day.
	staleReasonPendingMaxPerRun = 200
	// staleReasonQueueShare is the share of the respond queue the sweep may
	// fill: live decides (enqueueDecide) are dropped once the queue reaches
	// respondQueueMax, so the sweep leaves them the other half.
	staleReasonQueueShare = respondQueueMax / 2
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

// StaleReasoning lists the findings whose cached plan is stale, those
// awaiting a governor first, then oldest decision first.
// *reasoncache.Service implements it.
type StaleReasoning interface {
	ListStale(ctx context.Context, limit int) ([]reasoncache.StalePlan, error)
}

// QueuePriorityBackfill stamps the review-queue priority of the pending
// decisions recorded without one, idempotently. *govern.Service implements it.
type QueuePriorityBackfill interface {
	BackfillQueuePriorities(ctx context.Context) (int, error)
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

// StaleReasonSweepWorker queues DecideArgs for stale plans: at most
// staleReasonPendingMaxPerRun awaiting a governor first, then at most
// staleReasonMaxPerRun others, oldest first, and never past half the respond
// queue (staleReasonQueueShare), so a live decide still fits. Only for
// findings the decide worker would accept (RespondWorker.current: not
// resolved unless a threat, suppressed, alert-only or below the reasoning
// threshold), only with an LLM configured, and only while the reasoning
// budget has headroom; each decide's model call reserves against the budget
// again when it runs (llmusage.Service.Client). A run twice over queues
// nothing twice: a decided plan is no longer stale, and DecideArgs is unique
// while queued.
type StaleReasonSweepWorker struct {
	river.WorkerDefaults[StaleReasonSweepArgs]
	stale     StaleReasoning
	decide    *RespondWorker // its current() is the one acceptance rule
	budget    LLMBudget      // nil: no budget configured, nothing to check
	reasoning bool           // an LLM is configured
	queue     func(ctx context.Context) (decideQueue, error)
	// priorities, when set, is run first on every sweep, LLM or not: a
	// decision carried by a supersede after the worker started would
	// otherwise read first in the review queue until the next start.
	priorities QueuePriorityBackfill
}

func (w *StaleReasonSweepWorker) Timeout(_ *river.Job[StaleReasonSweepArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *StaleReasonSweepWorker) Work(ctx context.Context, _ *river.Job[StaleReasonSweepArgs]) error {
	logger := log.FromContext(ctx)
	if w.priorities != nil {
		if n, err := w.priorities.BackfillQueuePriorities(ctx); err != nil {
			logger.Warn().Err(err).Int("stamped", n).Msg("stale_reason_sweep: queue priority backfill stopped; the next sweep resumes it")
		} else if n > 0 {
			logger.Info().Int("stamped", n).Msg("stale_reason_sweep: queue priorities backfilled")
		}
	}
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
	room := staleReasonQueueShare - depth
	if room <= 0 {
		logger.Info().Int("queue_depth", depth).Msg("stale_reason_sweep: respond queue's share for the sweep is full; nothing queued")
		return nil
	}
	plans, err := w.stale.ListStale(ctx, staleReasonScan)
	if err != nil {
		return fmt.Errorf("stale_reason_sweep: %w", err)
	}
	pending, others, skipped := 0, 0, 0
	for _, p := range plans {
		if pending+others >= room || !p.Pending && others >= staleReasonMaxPerRun {
			break // the scan lists every pending plan before any other
		}
		if p.Pending && pending >= staleReasonPendingMaxPerRun {
			continue
		}
		f, skip, err := w.decide.current(ctx, p.FindingID, p.Pending)
		if err != nil {
			return fmt.Errorf("stale_reason_sweep: %w", err)
		}
		if skip != "" {
			skipped++
			continue
		}
		args := DecideArgs{Finding: f, PendingThreat: p.Pending && f.Type == "threat"}
		if _, err := q.Insert(ctx, args, nil); err != nil {
			return fmt.Errorf("stale_reason_sweep: queue %s: %w", p.FindingID, err)
		}
		if p.Pending {
			pending++
		} else {
			others++
		}
	}
	logger.Info().Int("stale_read", len(plans)).Int("queued_pending", pending).Int("queued_other", others).
		Int("not_decidable", skipped).Msg("stale_reason_sweep: queued fresh decisions for stale plans")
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
