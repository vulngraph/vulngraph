package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// changeRunsTimeout bounds one change_runs statement. They only measure: a
// slow one is logged and skipped, never waited on.
const changeRunsTimeout = 5 * time.Second

// changeRunsKeep is how long a run is kept. A stage reached later is not
// measured.
const changeRunsKeep = 24 * time.Hour

type changeRunsRepo struct{ pool *pgxpool.Pool }

// changeRunsFor is the store over pool; nil without a pool.
func changeRunsFor(pool *pgxpool.Pool) changeRunStore {
	if pool == nil {
		return nil
	}
	return changeRunsRepo{pool: pool}
}

func (r changeRunsRepo) Record(ctx context.Context, run changeRun) error {
	q := sqlcgen.New(r.pool)
	if err := q.RecordChangeRun(ctx, sqlcgen.RecordChangeRunParams{
		RunID: run.ID, ConnectorID: run.ConnectorID, Origin: run.Origin, OriginMs: run.OriginMs,
	}); err != nil {
		return fmt.Errorf("changeRuns.Record: %w", err)
	}
	if err := q.PurgeChangeRuns(ctx, changeRunsKeep.Seconds()); err != nil {
		return fmt.Errorf("changeRuns.Record: purge: %w", err)
	}
	return nil
}

func (r changeRunsRepo) Synced(ctx context.Context, runID int64) error {
	if err := sqlcgen.New(r.pool).MarkChangeRunSynced(ctx, runID); err != nil {
		return fmt.Errorf("changeRuns.Synced: %w", err)
	}
	return nil
}

func (r changeRunsRepo) Correlated(ctx context.Context, runIDs []int64) ([]changeRun, error) {
	rows, err := sqlcgen.New(r.pool).MarkChangeRunsCorrelated(ctx, runIDs)
	if err != nil {
		return nil, fmt.Errorf("changeRuns.Correlated: %w", err)
	}
	out := make([]changeRun, len(rows))
	for i, row := range rows {
		out[i] = changeRun{ID: row.RunID, ConnectorID: row.ConnectorID, Origin: row.Origin, OriginMs: row.OriginMs}
	}
	return out, nil
}

func (r changeRunsRepo) Visible(ctx context.Context, startedAt time.Time) ([]changeRun, error) {
	rows, err := sqlcgen.New(r.pool).MarkChangeRunsVisible(ctx, startedAt)
	if err != nil {
		return nil, fmt.Errorf("changeRuns.Visible: %w", err)
	}
	out := make([]changeRun, len(rows))
	for i, row := range rows {
		out[i] = changeRun{ID: row.RunID, ConnectorID: row.ConnectorID, Origin: row.Origin, OriginMs: row.OriginMs}
	}
	return out, nil
}
