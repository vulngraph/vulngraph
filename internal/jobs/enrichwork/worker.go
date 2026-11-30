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

type Processor interface {
	ProcessEnrichment(context.Context, []Input) error
}

type Worker struct {
	river.WorkerDefaults[EnrichBatchArgs]
	Repo      *Repo
	Processor Processor
}

func NewWorker(repo *Repo, processor Processor) *Worker {
	return &Worker{Repo: repo, Processor: processor}
}

func (*Worker) Timeout(*river.Job[EnrichBatchArgs]) time.Duration { return 5 * time.Minute }

func (w *Worker) Work(ctx context.Context, job *river.Job[EnrichBatchArgs]) error {
	// Yield after bounded pages so urgent work and other shards get a turn.
	// Unlike a per-finding job, one admission covers at most 128 hydrated rows
	// at a time. The capacity middleware must hold its permit for this callback.
	for range 16 {
		page, err := w.Repo.Page(ctx, job.Args.Shard)
		if err != nil {
			return err
		}
		if len(page) > 0 {
			inputs := make([]Input, len(page))
			for i, row := range page {
				inputs[i] = row.Input
			}
			if err := w.Processor.ProcessEnrichment(ctx, inputs); err != nil {
				return fmt.Errorf("Work: score: %w", err)
			}
		}
		done, err := w.Repo.Ack(ctx, job, page)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
	return w.Repo.FinishSlice(ctx, job)
}
