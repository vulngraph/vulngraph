package intel

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

func (r *PGRepo) GetCTScanState(ctx context.Context) (CTScanState, error) {
	row, err := sqlcgen.New(r.pool).GetCTScanState(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return CTScanState{Reason: "scan_not_run"}, nil
	}
	if err != nil {
		return CTScanState{}, fmt.Errorf("GetCTScanState: %w", err)
	}
	return CTScanState{StartedAt: row.StartedAt, CompletedAt: row.CompletedAt.Time, Known: row.Known, Reason: row.Reason, Domains: row.Domains}, nil
}

func (r *PGRepo) PutCTScanState(ctx context.Context, state CTScanState) error {
	p := sqlcgen.PutCTScanStateParams{StartedAt: state.StartedAt, Known: state.Known, Reason: state.Reason, Domains: append([]string{}, state.Domains...)}
	if !state.CompletedAt.IsZero() {
		p.CompletedAt = pgtype.Timestamptz{Time: state.CompletedAt, Valid: true}
	}
	if err := sqlcgen.New(r.pool).PutCTScanState(ctx, p); err != nil {
		return fmt.Errorf("PutCTScanState: %w", err)
	}
	return nil
}
