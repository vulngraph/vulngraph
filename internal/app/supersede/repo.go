package supersede

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo implements Repo on Postgres.
//
// It writes the suppress, govern, note, enrich alert, reasoning and code-fix
// tables directly, which no other domain does: the copy of a finding's human
// state and the record that it was copied must commit together, or a crash
// between them either loses the state or copies it twice. Each copy is the
// stored row with only its finding id swapped, so nothing is invented.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// Carry records the pair and copies the old finding's human state to the new
// one in one transaction. A pair already recorded copies nothing.
func (r *PGRepo) Carry(ctx context.Context, p Pair) (Carried, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Carried{}, fmt.Errorf("Carry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	n, err := q.InsertSupersession(ctx, sqlcgen.InsertSupersessionParams{OldID: p.OldID, NewID: p.NewID})
	if err != nil {
		return Carried{}, fmt.Errorf("Carry: record: %w", err)
	}
	if n == 0 {
		return Carried{}, nil
	}
	out := Carried{Pairs: 1}
	for _, c := range []struct {
		name string
		into *int64
		copy func() (int64, error)
	}{
		{"suppression", &out.Suppressions, func() (int64, error) {
			return q.CopySuppressionTo(ctx, sqlcgen.CopySuppressionToParams{OldID: p.OldID, NewID: p.NewID})
		}},
		{"verdict", &out.Verdicts, func() (int64, error) {
			return q.CopyDecisionVerdictTo(ctx, sqlcgen.CopyDecisionVerdictToParams{OldID: p.OldID, NewID: p.NewID})
		}},
		{"notes", &out.Notes, func() (int64, error) {
			return q.CopyFindingNotesTo(ctx, sqlcgen.CopyFindingNotesToParams{OldID: p.OldID, NewID: p.NewID})
		}},
		{"alert state", &out.AlertStates, func() (int64, error) {
			return q.CopyAlertStateTo(ctx, sqlcgen.CopyAlertStateToParams{OldID: p.OldID, NewID: p.NewID})
		}},
		{"reasoning", &out.Reasoning, func() (int64, error) {
			return q.CopyReasoningTo(ctx, sqlcgen.CopyReasoningToParams{OldID: p.OldID, NewID: p.NewID})
		}},
		{"code-fix links", &out.CodeFixLinks, func() (int64, error) {
			return q.CopyCodeFixLinksTo(ctx, sqlcgen.CopyCodeFixLinksToParams{OldID: p.OldID, NewID: p.NewID})
		}},
	} {
		got, err := c.copy()
		if err != nil {
			return Carried{}, fmt.Errorf("Carry: %s: %w", c.name, err)
		}
		*c.into = got
	}
	if err := tx.Commit(ctx); err != nil {
		return Carried{}, fmt.Errorf("Carry: commit: %w", err)
	}
	return out, nil
}

// Recorded returns the pairs already recorded for the given new ids.
func (r *PGRepo) Recorded(ctx context.Context, newIDs []string) ([]Pair, error) {
	rows, err := r.q.ListSupersessionsByNewIDs(ctx, newIDs)
	if err != nil {
		return nil, fmt.Errorf("Recorded: %w", err)
	}
	out := make([]Pair, 0, len(rows))
	for _, row := range rows {
		out = append(out, Pair{OldID: row.OldID, NewID: row.NewID})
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
