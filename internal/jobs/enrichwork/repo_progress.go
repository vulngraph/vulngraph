package enrichwork

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

var ErrProgressConflict = errors.New("enrichwork: enumeration checkpoint changed")

type Progress struct {
	Cursor   string
	Revision int64
}

func (r *Repo) Progress(ctx context.Context, mode string) (Progress, error) {
	row, err := sqlcgen.New(r.pool).GetEnrichmentScan(ctx, mode)
	if err != nil {
		return Progress{}, fmt.Errorf("Progress: %w", err)
	}
	return Progress{Cursor: row.CursorValue, Revision: row.Revision}, nil
}

// EnqueuePage commits the original key cursor only with durable invalidations.
// No finding/graph read is permitted inside this brief transaction. A failed
// admission or stale checkpoint leaves both progress and pending work unchanged.
func (r *Repo) EnqueuePage(ctx context.Context, client *river.Client[pgx.Tx], mode string, before Progress, cursor string, inputs []Input, priority int) error {
	if len(cursor) > 1<<20 {
		return fmt.Errorf("EnqueuePage: checkpoint exceeds 1 MiB")
	}
	groups, err := groupInputs(inputs, priority)
	if err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("EnqueuePage: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns this transaction.
	q := sqlcgen.New(tx)
	revision, err := q.LockEnrichmentScan(ctx, mode)
	if err != nil {
		return fmt.Errorf("EnqueuePage: lock: %w", err)
	}
	if revision != before.Revision {
		return ErrProgressConflict
	}
	if err := enqueueGroups(ctx, tx, client, groups, priority); err != nil {
		return err
	}
	if err := q.SaveEnrichmentScan(ctx, sqlcgen.SaveEnrichmentScanParams{Mode: mode, CursorValue: cursor}); err != nil {
		return fmt.Errorf("EnqueuePage: save: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("EnqueuePage: commit: %w", err)
	}
	return nil
}
