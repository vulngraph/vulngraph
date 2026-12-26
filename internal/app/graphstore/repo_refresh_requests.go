package graphstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRefreshRequestRepo is the graph_refresh_requests counters and the
// graph_engine_replicas table (migration 00067): correlate increments the
// counters, and every graph engine polls them and records what it has built.
type PGRefreshRequestRepo struct {
	q *sqlcgen.Queries
}

func NewPGRefreshRequestRepo(pool *pgxpool.Pool) *PGRefreshRequestRepo {
	return &PGRefreshRequestRepo{q: sqlcgen.New(pool)}
}

// RequestRefresh records one more full request and returns its number.
func (r *PGRefreshRequestRepo) RequestRefresh(ctx context.Context) (int64, error) {
	n, err := r.q.BumpGraphRefreshRequest(ctx)
	if err != nil {
		return 0, fmt.Errorf("RequestRefresh: %w", err)
	}
	return n, nil
}

// RequestPartialRefresh records one more partial-correlate request.
func (r *PGRefreshRequestRepo) RequestPartialRefresh(ctx context.Context) error {
	if err := r.q.BumpGraphPartialRefreshRequest(ctx); err != nil {
		return fmt.Errorf("RequestPartialRefresh: %w", err)
	}
	return nil
}

// RefreshRequested returns the latest full and partial request numbers, zero
// before the first.
func (r *PGRefreshRequestRepo) RefreshRequested(ctx context.Context) (full, partial int64, err error) {
	row, err := r.q.GetGraphRefreshRequest(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("RefreshRequested: %w", err)
	}
	return row.Requested, row.PartialRequested, nil
}

// RecordReplica stores the full request number engineID's last sync covered,
// and forgets replicas not seen for a day (each process start is a new id).
func (r *PGRefreshRequestRepo) RecordReplica(ctx context.Context, engineID string, covered int64) error {
	if err := r.q.UpsertGraphEngineReplica(ctx, sqlcgen.UpsertGraphEngineReplicaParams{EngineID: engineID, Covered: covered}); err != nil {
		return fmt.Errorf("RecordReplica: %w", err)
	}
	if err := r.q.DeleteStaleGraphEngineReplicas(ctx); err != nil {
		return fmt.Errorf("RecordReplica: %w", err)
	}
	return nil
}

// LiveReplicas returns, per replica that polled within window, what it covers.
func (r *PGRefreshRequestRepo) LiveReplicas(ctx context.Context, window time.Duration) (map[string]int64, error) {
	rows, err := r.q.ListLiveGraphEngineReplicas(ctx, window.Seconds())
	if err != nil {
		return nil, fmt.Errorf("LiveReplicas: %w", err)
	}
	out := make(map[string]int64, len(rows))
	for _, row := range rows {
		out[row.EngineID] = row.Covered
	}
	return out, nil
}

// DeregisterReplica removes engineID's row on a clean shutdown, so tracked
// refreshes do not wait for a replica that is gone.
func (r *PGRefreshRequestRepo) DeregisterReplica(ctx context.Context, engineID string) error {
	if err := r.q.DeleteGraphEngineReplica(ctx, engineID); err != nil {
		return fmt.Errorf("DeregisterReplica: %w", err)
	}
	return nil
}
