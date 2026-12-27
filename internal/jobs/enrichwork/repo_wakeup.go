package enrichwork

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// InsertManyTx's pinned River conflict UPDATE locks each returned job row.
// Priority is not updated on that conflict. A queued/snoozed wakeup may therefore
// be superseded using supported cancellation+enqueue APIs in this transaction.
// Running work is never cancelled for priority: it reads urgent rows next and
// hands off at its bounded slice boundary. Cancelled wakeups retain audit output.
func ensureWakeups(ctx context.Context, tx pgx.Tx, client *river.Client[pgx.Tx], params []river.InsertManyParams) error {
	if len(params) == 0 {
		return nil
	}
	results, err := client.InsertManyTx(ctx, tx, params)
	if err != nil {
		return fmt.Errorf("ensureWakeups: insert: %w", err)
	}
	type wakeKey struct {
		kind  string
		shard int16
	}
	byShard := make(map[wakeKey]river.InsertManyParams, len(params))
	for _, p := range params {
		shard, _ := p.Args.(BatchArgs).batch()
		byShard[wakeKey{p.Args.Kind(), shard}] = p
	}
	for _, result := range results {
		// Both lanes' arguments are {"shard": n}.
		var args EnrichBatchArgs
		if err := json.Unmarshal(result.Job.EncodedArgs, &args); err != nil {
			return fmt.Errorf("ensureWakeups: returned args: %w", err)
		}
		p, ok := byShard[wakeKey{result.Job.Kind, args.Shard}]
		if !ok {
			return fmt.Errorf("ensureWakeups: unexpected returned wakeup")
		}
		wanted := p.InsertOpts.Priority
		if !result.UniqueSkippedAsDuplicate || result.Job.Priority <= wanted || result.Job.State == rivertype.JobStateRunning {
			continue
		}
		cancelled, err := client.JobCancelTx(ctx, tx, result.Job.ID)
		if err != nil {
			return fmt.Errorf("ensureWakeups: cancel queued: %w", err)
		}
		if cancelled.State != rivertype.JobStateCancelled {
			return fmt.Errorf("ensureWakeups: locked queued wakeup unexpectedly running")
		}
		next, err := client.InsertTx(ctx, tx, p.Args, p.InsertOpts)
		if err != nil {
			return fmt.Errorf("ensureWakeups: replace: %w", err)
		}
		_, err = client.JobUpdateTx(ctx, tx, result.Job.ID, &river.JobUpdateParams{Output: map[string]any{"enrichment_promoted_to": next.Job.ID, "priority": wanted, "shard": args.Shard}})
		if err != nil {
			return fmt.Errorf("ensureWakeups: record promotion: %w", err)
		}
	}
	return nil
}

// FinishSlice relinquishes execution after bounded pages without losing the
// priority of work admitted while this job was running. Pending rows, current
// completion and its successor's wakeup share the shard lock and transaction.
// The successor works the same lane, and only while that lane has rows left.
func FinishSlice[T BatchArgs](ctx context.Context, r *Repo, job *river.Job[T]) error {
	shard, lane := job.Args.batch()
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("FinishSlice: client: %w", err)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("FinishSlice: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	q := sqlcgen.New(tx)
	if _, err := q.LockEnrichmentShard(ctx, shard); err != nil {
		return fmt.Errorf("FinishSlice: lock: %w", err)
	}
	if _, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job); err != nil {
		return fmt.Errorf("FinishSlice: complete: %w", err)
	}
	priority, err := lanePriority(ctx, q, shard, lane)
	if err != nil {
		return fmt.Errorf("FinishSlice: %w", err)
	}
	if priority > 0 {
		if err := ensureWakeups(ctx, tx, client, []river.InsertManyParams{lane.wakeup(shard, int(priority))}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("FinishSlice: commit: %w", err)
	}
	return nil
}
