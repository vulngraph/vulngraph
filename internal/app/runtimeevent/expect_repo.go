package runtimeevent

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

// ExpectationPGRepo keeps expected marks in Postgres.
type ExpectationPGRepo struct {
	q *sqlcgen.Queries
}

func NewExpectationPGRepo(pool *pgxpool.Pool) *ExpectationPGRepo {
	return &ExpectationPGRepo{q: sqlcgen.New(pool)}
}

// Put stores e, replacing any mark on the same (asset, source, rule). A
// proposed e never replaces a confirmed mark that has not lapsed at now
// (ErrConfirmedMarkExists).
func (r *ExpectationPGRepo) Put(ctx context.Context, e Expectation, now time.Time) (Expectation, error) {
	var confirmedAt pgtype.Timestamptz
	if !e.ConfirmedAt.IsZero() {
		confirmedAt = pgtype.Timestamptz{Time: e.ConfirmedAt, Valid: true}
	}
	row, err := r.q.UpsertRuntimeEventExpectation(ctx, sqlcgen.UpsertRuntimeEventExpectationParams{
		AssetID: e.AssetID, Source: e.Source, Rule: e.Rule, Reason: e.Reason, SetBy: e.SetBy,
		AuthorKind: e.AuthorKind, Status: e.Status, Now: now, ExpiresAt: e.ExpiresAt,
		ConfirmedBy: e.ConfirmedBy, ConfirmedAt: confirmedAt,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Expectation{}, ErrConfirmedMarkExists
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Put: %w", err)
	}
	return toExpectation(row), nil
}

// Get returns the mark whether or not it has lapsed (ErrExpectationNotFound if
// there is none).
func (r *ExpectationPGRepo) Get(ctx context.Context, assetID, source, rule string) (Expectation, error) {
	row, err := r.q.GetRuntimeEventExpectation(ctx, sqlcgen.GetRuntimeEventExpectationParams{AssetID: assetID, Source: source, Rule: rule})
	if errors.Is(err, pgx.ErrNoRows) {
		return Expectation{}, ErrExpectationNotFound
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Get: %w", err)
	}
	return toExpectation(row), nil
}

// ForAssets returns every mark, lapsed or not, on the named assets.
func (r *ExpectationPGRepo) ForAssets(ctx context.Context, assetIDs []string) ([]Expectation, error) {
	rows, err := r.q.ListRuntimeEventExpectations(ctx, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("ForAssets: %w", err)
	}
	out := make([]Expectation, len(rows))
	for i, row := range rows {
		out[i] = toExpectation(row)
	}
	return out, nil
}

// Confirm marks an unlapsed proposed mark confirmed (ErrExpectationNotFound if
// there is none to confirm).
func (r *ExpectationPGRepo) Confirm(ctx context.Context, assetID, source, rule, by string, reviewed, now time.Time) (Expectation, error) {
	row, err := r.q.ConfirmRuntimeEventExpectation(ctx, sqlcgen.ConfirmRuntimeEventExpectationParams{
		AssetID: assetID, Source: source, Rule: rule, ConfirmedBy: by, Now: now, Reviewed: reviewed,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Expectation{}, ErrExpectationNotFound
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	return toExpectation(row), nil
}

// Delete removes the mark, lapsed or not (ErrExpectationNotFound if there is none).
func (r *ExpectationPGRepo) Delete(ctx context.Context, assetID, source, rule string) error {
	n, err := r.q.DeleteRuntimeEventExpectation(ctx, sqlcgen.DeleteRuntimeEventExpectationParams{AssetID: assetID, Source: source, Rule: rule})
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrExpectationNotFound
	}
	return nil
}

func toExpectation(row sqlcgen.RuntimeEventExpectation) Expectation {
	return Expectation{
		AssetID: row.AssetID, Source: row.Source, Rule: row.Rule, Reason: row.Reason, SetBy: row.SetBy,
		AuthorKind: row.AuthorKind, Status: row.Status, SetAt: row.SetAt, ExpiresAt: row.ExpiresAt,
		ConfirmedBy: row.ConfirmedBy, ConfirmedAt: row.ConfirmedAt.Time,
	}
}
