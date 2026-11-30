package repocache

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

type PGRepo struct {
	q *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool)} }

// Get returns the stored entry, or false when there is none.
func (r *PGRepo) Get(ctx context.Context, connectorID, repo, kind string) (Entry, bool, error) {
	row, err := r.q.GetGitHubRepoDerivation(ctx, sqlcgen.GetGitHubRepoDerivationParams{
		ConnectorID: connectorID, Repo: repo, Kind: kind,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, fmt.Errorf("Get: %w", err)
	}
	return Entry{
		ConnectorID:   connectorID,
		Repo:          repo,
		Kind:          kind,
		TreeSHA:       row.TreeSha,
		DefaultBranch: row.DefaultBranch,
		Version:       int(row.DerivationVersion),
		Payload:       row.Payload,
		StoredAt:      row.StoredAt,
	}, true, nil
}

// Put replaces the entry for (connector, repo, kind). StoredAt is set by the
// database.
func (r *PGRepo) Put(ctx context.Context, e Entry) error {
	err := r.q.PutGitHubRepoDerivation(ctx, sqlcgen.PutGitHubRepoDerivationParams{
		ConnectorID:       e.ConnectorID,
		Repo:              e.Repo,
		Kind:              e.Kind,
		TreeSha:           e.TreeSHA,
		DefaultBranch:     e.DefaultBranch,
		DerivationVersion: int32(e.Version),
		Payload:           e.Payload,
	})
	if err != nil {
		return fmt.Errorf("Put: %w", err)
	}
	return nil
}
