package ratebudget

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// storeTimeout bounds one bucket transaction; a slow one falls back to the
// process's own bucket (Limiter.spend) rather than stall a collector.
const storeTimeout = 2 * time.Second

// maxStoreConns bounds the pool connections a process's bucket transactions
// hold at once, so a burst of collector calls cannot starve River and the
// sync's own writes of the shared worker pool.
const maxStoreConns = 4

// PGStore keeps the buckets in api_rate_budgets.
type PGStore struct {
	pool  *pgxpool.Pool
	slots chan struct{}
}

// NewPGStore is the store over pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool, slots: make(chan struct{}, maxStoreConns)}
}

// Spend implements Store: one transaction that locks key's row, creating it
// full, applies Spend and writes the result back. It waits for one of the
// process's maxStoreConns slots within storeTimeout.
func (s *PGStore) Spend(ctx context.Context, key string, lim Limit, want float64, pause, now time.Time) (float64, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return 0, 0, fmt.Errorf("ratebudget.Spend: no store slot: %w", ctx.Err())
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := sqlcgen.New(tx)
	row, err := q.LockRateBudget(ctx, sqlcgen.LockRateBudgetParams{Key: key, Tokens: lim.Burst, Now: now})
	if err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: lock %s: %w", key, err)
	}
	state := State{Tokens: row.Tokens, RefilledAt: row.RefilledAt}
	if row.PausedUntil.Valid {
		state.PausedUntil = row.PausedUntil.Time
	}
	next, granted, wait := Spend(state, lim, want, pause, now)
	paused := pgtype.Timestamptz{}
	if !next.PausedUntil.IsZero() {
		// Postgres keeps microseconds: round up, so a pause is never shorter
		// than asked.
		until := next.PausedUntil
		if t := until.Truncate(time.Microsecond); t.Before(until) {
			until = t.Add(time.Microsecond)
		}
		paused = pgtype.Timestamptz{Time: until, Valid: true}
	}
	if err := q.SetRateBudget(ctx, sqlcgen.SetRateBudgetParams{Key: key, Tokens: next.Tokens, RefilledAt: next.RefilledAt, PausedUntil: paused}); err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: write %s: %w", key, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: commit %s: %w", key, err)
	}
	return granted, wait, nil
}
