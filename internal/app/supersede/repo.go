package supersede

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo implements Repo on Postgres. It writes only this package's tables;
// the state each pair carries is copied by the domain that owns it.
type PGRepo struct{ q *sqlcgen.Queries }

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool)} }

// Record records a carried pair and the old finding's first detection.
func (r *PGRepo) Record(ctx context.Context, p Pair, oldFirstSeen time.Time) error {
	if _, err := r.q.InsertSupersession(ctx, sqlcgen.InsertSupersessionParams{OldID: p.OldID, NewID: p.NewID, OldFirstSeen: oldFirstSeen}); err != nil {
		return fmt.Errorf("Record: %w", err)
	}
	return nil
}

// RecordedByNew returns the pairs recorded for the given new ids, with each
// old finding's first detection.
func (r *PGRepo) RecordedByNew(ctx context.Context, newIDs []string) ([]Recorded, error) {
	rows, err := r.q.ListSupersessionsByNewIDs(ctx, newIDs)
	if err != nil {
		return nil, fmt.Errorf("RecordedByNew: %w", err)
	}
	out := make([]Recorded, 0, len(rows))
	for _, row := range rows {
		out = append(out, Recorded{Pair: Pair{OldID: row.OldID, NewID: row.NewID}, OldFirstSeen: row.OldFirstSeen})
	}
	return out, nil
}

// RecordedByOld returns the pairs recorded for the given old ids.
func (r *PGRepo) RecordedByOld(ctx context.Context, oldIDs []string) ([]Pair, error) {
	rows, err := r.q.ListSupersessionsByOldIDs(ctx, oldIDs)
	if err != nil {
		return nil, fmt.Errorf("RecordedByOld: %w", err)
	}
	out := make([]Pair, 0, len(rows))
	for _, row := range rows {
		out = append(out, Pair{OldID: row.OldID, NewID: row.NewID})
	}
	return out, nil
}

// MarkChecked records that the given new ids have no predecessor to carry.
func (r *PGRepo) MarkChecked(ctx context.Context, newIDs []string) error {
	if err := r.q.MarkPredecessorChecked(ctx, newIDs); err != nil {
		return fmt.Errorf("MarkChecked: %w", err)
	}
	return nil
}

// Checked returns the given new ids already marked as having no predecessor.
func (r *PGRepo) Checked(ctx context.Context, newIDs []string) (map[string]bool, error) {
	ids, err := r.q.ListPredecessorChecked(ctx, newIDs)
	if err != nil {
		return nil, fmt.Errorf("Checked: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// Links reads both directions of one finding's supersessions.
func (r *PGRepo) Links(ctx context.Context, id string) (Links, error) {
	by, err := r.q.ListSupersededBy(ctx, id)
	if err != nil {
		return Links{}, fmt.Errorf("Links: superseded by: %w", err)
	}
	of, err := r.q.ListSupersedes(ctx, id)
	if err != nil {
		return Links{}, fmt.Errorf("Links: supersedes: %w", err)
	}
	return Links{SupersededBy: by, Supersedes: of}, nil
}
