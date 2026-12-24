package compliance

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGExceptionRepo implements ExceptionStore on Postgres (compliance_exceptions).
type PGExceptionRepo struct {
	q *sqlcgen.Queries
}

func NewPGExceptionRepo(pool *pgxpool.Pool) *PGExceptionRepo {
	return &PGExceptionRepo{q: sqlcgen.New(pool)}
}

func (r *PGExceptionRepo) Upsert(ctx context.Context, e Exception) (Exception, error) {
	row, err := r.q.UpsertComplianceException(ctx, sqlcgen.UpsertComplianceExceptionParams{
		ControlID: e.ControlID, ResourceID: e.ResourceID, Reason: e.Reason, CreatedBy: e.CreatedBy, ExpiresAt: e.ExpiresAt,
	})
	if err != nil {
		return Exception{}, fmt.Errorf("Upsert: %w", err)
	}
	return toException(row), nil
}

func (r *PGExceptionRepo) Delete(ctx context.Context, controlID, resourceID string) error {
	n, err := r.q.DeleteComplianceException(ctx, sqlcgen.DeleteComplianceExceptionParams{ControlID: controlID, ResourceID: resourceID})
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrExceptionNotFound
	}
	return nil
}

func (r *PGExceptionRepo) List(ctx context.Context) ([]Exception, error) {
	rows, err := r.q.ListComplianceExceptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	out := make([]Exception, 0, len(rows))
	for _, row := range rows {
		out = append(out, toException(row))
	}
	return out, nil
}

func toException(row sqlcgen.ComplianceException) Exception {
	return Exception{ControlID: row.ControlID, ResourceID: row.ResourceID, Reason: row.Reason,
		CreatedBy: row.CreatedBy, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt}
}
