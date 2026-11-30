package repocache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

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

// ReconcileListing applies one complete repository listing: it records every
// listed repository, replaces the entries of each repository the listing no
// longer holds with a departure marker, and drops markers that are settled (the
// repository is listed again, or the marker is older than departedBefore). It
// returns the repositories that still carry a marker. One transaction, and
// applying the same listing twice changes nothing.
func (r *PGRepo) ReconcileListing(ctx context.Context, connectorID string, listed []string, departedBefore time.Time) ([]string, error) {
	// A nil slice is a NULL array, and "repo = ANY(NULL)" matches nothing.
	if listed == nil {
		listed = []string{}
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("ReconcileListing: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := r.q.WithTx(tx)

	if err := q.MarkDepartedGitHubRepos(ctx, sqlcgen.MarkDepartedGitHubReposParams{ConnectorID: connectorID, Repos: listed}); err != nil {
		return nil, fmt.Errorf("ReconcileListing: mark departed: %w", err)
	}
	if err := q.DeleteDepartedGitHubRepoDerivations(ctx, sqlcgen.DeleteDepartedGitHubRepoDerivationsParams{ConnectorID: connectorID, Repos: listed}); err != nil {
		return nil, fmt.Errorf("ReconcileListing: delete departed entries: %w", err)
	}
	if err := q.DeleteSettledGitHubDepartures(ctx, sqlcgen.DeleteSettledGitHubDeparturesParams{
		ConnectorID: connectorID, Repos: listed, DepartedBefore: departedBefore,
	}); err != nil {
		return nil, fmt.Errorf("ReconcileListing: delete settled departures: %w", err)
	}
	if err := q.RecordListedGitHubRepos(ctx, sqlcgen.RecordListedGitHubReposParams{ConnectorID: connectorID, Repos: listed}); err != nil {
		return nil, fmt.Errorf("ReconcileListing: record listed: %w", err)
	}
	departed, err := q.ListDepartedGitHubRepos(ctx, connectorID)
	if err != nil {
		return nil, fmt.Errorf("ReconcileListing: list departed: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("ReconcileListing: commit: %w", err)
	}
	return departed, nil
}
