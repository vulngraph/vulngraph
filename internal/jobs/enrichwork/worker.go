package enrichwork

import (
	"context"
	"fmt"
	"time"

	"github.com/riverqueue/river"
)

// Processor scores a page of inputs. done is how many leading inputs it
// handled; only those are acknowledged, and the rest stay pending.
type Processor interface {
	ProcessEnrichment(context.Context, []Input) (done int, err error)
}

// pageReserve is the time a page needs before the job's deadline: the
// processor stops preparing 90 seconds before it to score and persist what it
// prepared. With less left, the job yields its slice (FinishSlice, which wakes
// a successor for the pending rows) rather than start a page the deadline
// would cut and River retry from the same rows.
const pageReserve = 150 * time.Second

// BatchWorker works one lane's pending rows of a shard.
type BatchWorker[T BatchArgs] struct {
	river.WorkerDefaults[T]
	Repo      *Repo
	Processor Processor
	// now is the clock pageReserve is measured on; nil is time.Now.
	now func() time.Time
}

// Worker works the change-driven lane, RescoreWorker the re-score wave's.
type (
	Worker        = BatchWorker[EnrichBatchArgs]
	RescoreWorker = BatchWorker[RescoreBatchArgs]
)

func NewWorker(repo *Repo, processor Processor) *Worker {
	return &BatchWorker[EnrichBatchArgs]{Repo: repo, Processor: processor}
}

func NewRescoreWorker(repo *Repo, processor Processor) *RescoreWorker {
	return &BatchWorker[RescoreBatchArgs]{Repo: repo, Processor: processor}
}

func (*BatchWorker[T]) Timeout(*river.Job[T]) time.Duration { return 5 * time.Minute }

func (w *BatchWorker[T]) Work(ctx context.Context, job *river.Job[T]) error {
	shard, lane := job.Args.batch()
	// Yield after bounded pages so urgent work and other shards get a turn.
	// Unlike a per-finding job, one admission covers at most 128 hydrated rows
	// at a time. The capacity middleware must hold its permit for this callback.
	for i := range 16 {
		if i > 0 && !w.pageFits(ctx) {
			break
		}
		page, err := w.Repo.LanePage(ctx, shard, lane)
		if err != nil {
			return err
		}
		handled := len(page)
		if len(page) > 0 {
			inputs := make([]Input, len(page))
			for i, row := range page {
				inputs[i] = row.Input
			}
			if handled, err = w.Processor.ProcessEnrichment(ctx, inputs); err != nil {
				return fmt.Errorf("Work: score: %w", err)
			}
			if handled < 0 || handled > len(page) {
				return fmt.Errorf("Work: processor handled %d of %d inputs", handled, len(page))
			}
		}
		done, err := Ack(ctx, w.Repo, job, page[:handled])
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if handled < len(page) {
			// The processor stopped at its time bound: the rest of the page stays
			// pending for the successor FinishSlice wakes.
			break
		}
	}
	return FinishSlice(ctx, w.Repo, job)
}

// pageFits reports whether a page still has pageReserve before the job's
// deadline. A ctx without one always fits.
func (w *BatchWorker[T]) pageFits(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	if !ok {
		return true
	}
	now := time.Now
	if w.now != nil {
		now = w.now
	}
	return deadline.Sub(now()) >= pageReserve
}
