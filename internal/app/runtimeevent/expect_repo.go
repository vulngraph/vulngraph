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
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewExpectationPGRepo(pool *pgxpool.Pool) *ExpectationPGRepo {
	return &ExpectationPGRepo{pool: pool, q: sqlcgen.New(pool)}
}

// Put stores e, replacing any mark on the same (asset, source, rule), and
// returns the mark it replaced (nil if none). In one transaction, under a lock
// on the asset, it deletes the asset's proposals that lapsed more than
// ProposalRetention ago, refuses a new mark past MaxMarksPerAsset
// (ErrTooManyMarks), and refuses a proposed e over a confirmed mark that has
// not lapsed at now (ErrConfirmedMarkExists).
func (r *ExpectationPGRepo) Put(ctx context.Context, e Expectation, now time.Time) (Expectation, *Expectation, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Expectation{}, nil, fmt.Errorf("Put: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a commit
	q := r.q.WithTx(tx)
	if err := q.LockRuntimeEventExpectations(ctx, e.AssetID); err != nil {
		return Expectation{}, nil, fmt.Errorf("Put: lock: %w", err)
	}
	if err := q.PruneRuntimeEventProposals(ctx, sqlcgen.PruneRuntimeEventProposalsParams{AssetID: e.AssetID, Cutoff: now.Add(-ProposalRetention)}); err != nil {
		return Expectation{}, nil, fmt.Errorf("Put: prune: %w", err)
	}
	others, err := q.CountRuntimeEventExpectationsExcept(ctx, sqlcgen.CountRuntimeEventExpectationsExceptParams{AssetID: e.AssetID, Source: e.Source, Rule: e.Rule})
	if err != nil {
		return Expectation{}, nil, fmt.Errorf("Put: count: %w", err)
	}
	var replaced *Expectation
	prior, err := q.GetRuntimeEventExpectation(ctx, sqlcgen.GetRuntimeEventExpectationParams{AssetID: e.AssetID, Source: e.Source, Rule: e.Rule})
	switch {
	case err == nil:
		p := toExpectation(prior)
		replaced = &p
	case !errors.Is(err, pgx.ErrNoRows):
		return Expectation{}, nil, fmt.Errorf("Put: read prior: %w", err)
	}
	if replaced == nil && others >= MaxMarksPerAsset {
		return Expectation{}, nil, ErrTooManyMarks
	}
	var confirmedAt pgtype.Timestamptz
	if !e.ConfirmedAt.IsZero() {
		confirmedAt = pgtype.Timestamptz{Time: e.ConfirmedAt, Valid: true}
	}
	row, err := q.UpsertRuntimeEventExpectation(ctx, sqlcgen.UpsertRuntimeEventExpectationParams{
		AssetID: e.AssetID, Source: e.Source, Rule: e.Rule, Reason: e.Reason, SetBy: e.SetBy,
		AuthorKind: e.AuthorKind, Status: e.Status, Now: now, ExpiresAt: e.ExpiresAt,
		ConfirmedBy: e.ConfirmedBy, ConfirmedAt: confirmedAt,
	})
	refused := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !refused {
		return Expectation{}, nil, fmt.Errorf("Put: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Expectation{}, nil, fmt.Errorf("Put: commit: %w", err)
	}
	if refused {
		return Expectation{}, nil, ErrConfirmedMarkExists
	}
	return toExpectation(row), replaced, nil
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

// ForAssets returns the marks, lapsed or not, on the named assets for the named rules.
func (r *ExpectationPGRepo) ForAssets(ctx context.Context, assetIDs []string, rules []RuleKey) ([]Expectation, error) {
	keys := make([]string, len(rules))
	for i, k := range rules {
		keys[i] = k.Source + "/" + k.Rule
	}
	rows, err := r.q.ListRuntimeEventExpectations(ctx, sqlcgen.ListRuntimeEventExpectationsParams{AssetIds: assetIDs, Keys: keys})
	if err != nil {
		return nil, fmt.Errorf("ForAssets: %w", err)
	}
	out := make([]Expectation, len(rows))
	for i, row := range rows {
		out[i] = toExpectation(row)
	}
	return out, nil
}

// Confirm marks an unlapsed proposed mark confirmed, but only the revision the
// person read: ErrStaleRevision when the mark was replaced since,
// ErrExpectationNotFound when there is none or it lapsed. A mark already
// confirmed at that very revision is returned as it is.
func (r *ExpectationPGRepo) Confirm(ctx context.Context, k MarkKey, by string, now time.Time) (Expectation, error) {
	row, err := r.q.ConfirmRuntimeEventExpectation(ctx, sqlcgen.ConfirmRuntimeEventExpectationParams{
		AssetID: k.AssetID, Source: k.Source, Rule: k.Rule, Revision: k.Revision, ConfirmedBy: by, Now: now,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return r.confirmedMeanwhile(ctx, k, now)
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	return toExpectation(row), nil
}

// confirmedMeanwhile settles a confirm that updated no row: the mark the person
// read is still there confirmed and unlapsed (returned unchanged), changed since
// (ErrStaleRevision), or gone or lapsed (ErrExpectationNotFound).
func (r *ExpectationPGRepo) confirmedMeanwhile(ctx context.Context, k MarkKey, now time.Time) (Expectation, error) {
	cur, err := r.Get(ctx, k.AssetID, k.Source, k.Rule)
	if err != nil {
		return Expectation{}, err
	}
	switch {
	case cur.Revision != k.Revision:
		return Expectation{}, ErrStaleRevision
	case cur.Status == StatusConfirmed && now.Before(cur.ExpiresAt):
		return cur, nil
	}
	return Expectation{}, ErrExpectationNotFound
}

// Remove deletes the revision of the mark the person read, lapsed or not, and
// returns the row it removed. ErrStaleRevision when the mark was replaced since,
// ErrExpectationNotFound when there is none.
func (r *ExpectationPGRepo) Remove(ctx context.Context, k MarkKey) (Expectation, error) {
	row, err := r.q.DeleteRuntimeEventExpectation(ctx, sqlcgen.DeleteRuntimeEventExpectationParams{
		AssetID: k.AssetID, Source: k.Source, Rule: k.Rule, Revision: k.Revision,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Expectation{}, r.whyNoRow(ctx, k)
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Remove: %w", err)
	}
	return toExpectation(row), nil
}

// whyNoRow explains a confirm or remove that touched no row: no mark, a mark
// with another revision, or the named revision in a state that cannot be confirmed.
func (r *ExpectationPGRepo) whyNoRow(ctx context.Context, k MarkKey) error {
	cur, err := r.Get(ctx, k.AssetID, k.Source, k.Rule)
	if err != nil {
		return err
	}
	if cur.Revision != k.Revision {
		return ErrStaleRevision
	}
	return ErrExpectationNotFound
}

func toExpectation(row sqlcgen.RuntimeEventExpectation) Expectation {
	return Expectation{
		AssetID: row.AssetID, Revision: row.Revision, Source: row.Source, Rule: row.Rule, Reason: row.Reason, SetBy: row.SetBy,
		AuthorKind: row.AuthorKind, Status: row.Status, SetAt: row.SetAt, ExpiresAt: row.ExpiresAt,
		ConfirmedBy: row.ConfirmedBy, ConfirmedAt: row.ConfirmedAt.Time,
	}
}
