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

// PGStore keeps the buckets in api_rate_budgets.
type PGStore struct{ pool *pgxpool.Pool }

// NewPGStore is the store over pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore { return &PGStore{pool: pool} }

// Spend implements Store: one transaction that locks key's row, creating it
// full, applies Spend and writes the result back.
func (s *PGStore) Spend(ctx context.Context, key string, lim Limit, want float64, pause, now time.Time) (float64, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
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
		paused = pgtype.Timestamptz{Time: next.PausedUntil, Valid: true}
	}
	if err := q.SetRateBudget(ctx, sqlcgen.SetRateBudgetParams{Key: key, Tokens: next.Tokens, RefilledAt: next.RefilledAt, PausedUntil: paused}); err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: write %s: %w", key, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("ratebudget.Spend: commit %s: %w", key, err)
	}
	return granted, wait, nil
}
