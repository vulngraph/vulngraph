package kevwatch

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

func (r *PGRepo) ReadRefreshStatus(ctx context.Context) (RefreshStatus, error) {
	row, err := r.q.GetKEVRefreshStatusG1(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshStatus{Reason: "kev_catalog_not_fetched"}, nil
	}
	if err != nil {
		return RefreshStatus{}, fmt.Errorf("ReadRefreshStatus: %w", err)
	}
	out := RefreshStatus{Known: row.Known}
	if row.LastSuccessAt.Valid {
		out.RefreshedAt = &row.LastSuccessAt.Time
	}
	if !out.Known {
		out.Reason = "kev_refresh_incomplete"
	}
	return out, nil
}

func (r *PGRepo) BeginRefresh(ctx context.Context, started time.Time) error {
	if err := r.q.BeginKEVRefreshG1(ctx, started); err != nil {
		return fmt.Errorf("BeginRefresh: %w", err)
	}
	return nil
}

func (r *PGRepo) FinishRefresh(ctx context.Context, started time.Time, known bool) error {
	if err := r.q.FinishKEVRefreshG1(ctx, sqlcgen.FinishKEVRefreshG1Params{StartedAt: started, FinishedAt: time.Now().UTC(), Known: known}); err != nil {
		return fmt.Errorf("FinishRefresh: %w", err)
	}
	return nil
}
