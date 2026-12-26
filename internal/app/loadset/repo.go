package loadset

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo stores the marker in Postgres: it needs an atomic increment and a
// compare-and-set across the version and a writer row, which ClickHouse cannot
// give.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

func (r *PGRepo) State(ctx context.Context) (State, error) {
	row, err := r.q.GetLoadSetState(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return State{}, ErrNoVersion
	}
	if err != nil {
		return State{}, fmt.Errorf("State: %w", err)
	}
	return State{Version: uint64(row.Version), WritesOpen: row.WritesOpen, ReadAt: row.ReadAt}, nil
}

// locked runs fn in a transaction holding the version row's lock, which is
// what serialises marker transactions.
func (r *PGRepo) locked(ctx context.Context, fn func(q *sqlcgen.Queries) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := r.q.WithTx(tx)
	if _, err := q.LockLoadSetVersion(ctx); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoVersion
		}
		return fmt.Errorf("lock: %w", err)
	}
	if err := fn(q); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (r *PGRepo) Update(ctx context.Context, key string, fn func(row Row, found bool) Change) error {
	err := r.locked(ctx, func(q *sqlcgen.Queries) error {
		stored, err := q.GetLoadSetWrite(ctx, key)
		found := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read: %w", err)
		}
		// A NULL written_at scans as the zero time, which Row defines as unknown.
		change := fn(Row{
			Token: stored.Token, Open: stored.Open, Overlapped: stored.Overlapped,
			Digest: stored.Digest, Seq: uint64(stored.Seq), OpenedAt: stored.OpenedAt,
			WrittenAt: stored.WrittenAt.Time,
		}, found)
		return applyChange(ctx, q, key, change)
	})
	if err != nil {
		return fmt.Errorf("Update: %w", err)
	}
	return nil
}

func applyChange(ctx context.Context, q *sqlcgen.Queries, key string, c Change) error {
	if c.Row != nil {
		if err := q.UpsertLoadSetWrite(ctx, sqlcgen.UpsertLoadSetWriteParams{
			Key: key, Token: c.Row.Token, Open: c.Row.Open, Overlapped: c.Row.Overlapped,
			Digest: c.Row.Digest, Seq: int64(c.Row.Seq), OpenedAt: c.Row.OpenedAt,
			WrittenAt: pgtype.Timestamptz{Time: c.Row.WrittenAt, Valid: !c.Row.WrittenAt.IsZero()},
		}); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
	if c.Delete {
		if err := q.DeleteLoadSetWrite(ctx, key); err != nil {
			return fmt.Errorf("delete: %w", err)
		}
	}
	if c.InvalidateAll {
		if err := q.InvalidateLoadSetDigests(ctx); err != nil {
			return fmt.Errorf("invalidate: %w", err)
		}
	}
	if c.Bump {
		if err := q.BumpLoadSetVersion(ctx); err != nil {
			return fmt.Errorf("bump: %w", err)
		}
	}
	return nil
}

func (r *PGRepo) Reap(ctx context.Context, before time.Time) error {
	err := r.locked(ctx, func(q *sqlcgen.Queries) error {
		n, err := q.ReapLoadSetWrites(ctx, before)
		if err != nil {
			return fmt.Errorf("delete: %w", err)
		}
		if n == 0 {
			return nil
		}
		return applyChange(ctx, q, "", Change{InvalidateAll: true, Bump: true})
	})
	if err != nil {
		return fmt.Errorf("Reap: %w", err)
	}
	return nil
}
