package enrichwork

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

// Forward completes a legacy per-finding job in the same transaction that
// publishes its pending revision. A concurrent legacy enqueue either dedupes
// before this publication or creates a successor after the commit; it cannot
// disappear into a completed handoff whose batch has already read its inputs.
func Forward[T river.JobArgs](ctx context.Context, repo *Repo, client *river.Client[pgx.Tx], job *river.Job[T], inputs []Input, priority int) error {
	groups, err := groupInputs(inputs, priority)
	if err != nil {
		return err
	}
	tx, err := repo.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("Forward: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	if err := enqueueGroups(ctx, tx, client, groups, priority); err != nil {
		return err
	}
	if _, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job); err != nil {
		return fmt.Errorf("Forward: complete: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("Forward: commit: %w", err)
	}
	return nil
}

// Handoff completes a producer job and inserts its successor in one
// transaction. A producer that pages a long source carries its cursor in the
// successor's arguments, so the chain cannot break between the completion and
// the insert, and a retry restarts from the cursor the failed job was given.
func Handoff[T river.JobArgs](ctx context.Context, repo *Repo, client *river.Client[pgx.Tx], job *river.Job[T], next river.JobArgs, opts *river.InsertOpts) error {
	tx, err := repo.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("Handoff: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	if _, err := client.InsertTx(ctx, tx, next, opts); err != nil {
		return fmt.Errorf("Handoff: successor: %w", err)
	}
	if _, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job); err != nil {
		return fmt.Errorf("Handoff: complete: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("Handoff: commit: %w", err)
	}
	return nil
}
