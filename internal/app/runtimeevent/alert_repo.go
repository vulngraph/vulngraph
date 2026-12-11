package runtimeevent

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// AlertDeliveryPGRepo is the runtime alert delivery ledger in Postgres.
type AlertDeliveryPGRepo struct{ q *sqlcgen.Queries }

// NewAlertDeliveryPGRepo builds the ledger.
func NewAlertDeliveryPGRepo(pool *pgxpool.Pool) *AlertDeliveryPGRepo {
	return &AlertDeliveryPGRepo{q: sqlcgen.New(pool)}
}

// Delivered reports which of the findings have a delivery record.
func (r *AlertDeliveryPGRepo) Delivered(ctx context.Context, findingIDs []string) (map[string]bool, error) {
	ids, err := r.q.DeliveredRuntimeAlerts(ctx, findingIDs)
	if err != nil {
		return nil, fmt.Errorf("Delivered: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// RecordDelivered records that the finding's alert was sent. A second record
// for the same finding keeps the first.
func (r *AlertDeliveryPGRepo) RecordDelivered(ctx context.Context, findingID string, at time.Time) error {
	if err := r.q.RecordRuntimeAlertDelivery(ctx, sqlcgen.RecordRuntimeAlertDeliveryParams{FindingID: findingID, DeliveredAt: at}); err != nil {
		return fmt.Errorf("RecordDelivered: %w", err)
	}
	return nil
}

// PruneDelivered deletes the records older than before.
func (r *AlertDeliveryPGRepo) PruneDelivered(ctx context.Context, before time.Time) error {
	if err := r.q.PruneRuntimeAlertDeliveries(ctx, before); err != nil {
		return fmt.Errorf("PruneDelivered: %w", err)
	}
	return nil
}
