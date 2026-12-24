package enrichwork

import (
	"context"
	"fmt"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type EnrichBatchArgs struct {
	Shard int16 `json:"shard"`
}

func (EnrichBatchArgs) Kind() string { return "enrich_batch" }
func (EnrichBatchArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: "enrich", MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{
		rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning, rivertype.JobStateRetryable, rivertype.JobStateScheduled,
	}}}
}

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

type Worker struct {
	river.WorkerDefaults[EnrichBatchArgs]
	Repo      *Repo
	Processor Processor
	// now is the clock pageReserve is measured on; nil is time.Now.
	now func() time.Time
}

func NewWorker(repo *Repo, processor Processor) *Worker {
	return &Worker{Repo: repo, Processor: processor}
}

func (*Worker) Timeout(*river.Job[EnrichBatchArgs]) time.Duration { return 5 * time.Minute }

func (w *Worker) Work(ctx context.Context, job *river.Job[EnrichBatchArgs]) error {
	// Yield after bounded pages so urgent work and other shards get a turn.
	// Unlike a per-finding job, one admission covers at most 128 hydrated rows
	// at a time. The capacity middleware must hold its permit for this callback.
	for i := range 16 {
		if i > 0 && !w.pageFits(ctx) {
			break
		}
		page, err := w.Repo.Page(ctx, job.Args.Shard)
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
		done, err := w.Repo.Ack(ctx, job, page[:handled])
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
	return w.Repo.FinishSlice(ctx, job)
}

// pageFits reports whether a page still has pageReserve before the job's
// deadline. A ctx without one always fits.
func (w *Worker) pageFits(ctx context.Context) bool {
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
