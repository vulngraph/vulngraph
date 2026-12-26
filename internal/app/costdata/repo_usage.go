package costdata

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// usageSaveBatch bounds one round trip of usage upserts: an organization
// connector stores accounts × usage types × 30 days per collection.
const usageSaveBatch = 1000

// SaveUsageSnapshots upserts a batch of usage rows. A row already stored
// under the same key is overwritten, so a re-run is idempotent and a revised
// day replaces the earlier figure.
func (r *PGRepo) SaveUsageSnapshots(ctx context.Context, snaps []UsageSnapshot) error {
	const q = `
INSERT INTO cost_usage_snapshots (connector_id, account_id, family, usage_type, cost_usd, usage_qty, period_date)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (connector_id, account_id, family, usage_type, period_date)
DO UPDATE SET cost_usd = EXCLUDED.cost_usd, usage_qty = EXCLUDED.usage_qty, collected_at = now()`

	for start := 0; start < len(snaps); start += usageSaveBatch {
		batch := &pgx.Batch{}
		for _, s := range snaps[start:min(start+usageSaveBatch, len(snaps))] {
			batch.Queue(q, s.ConnectorID, s.AccountID, s.Family, s.UsageType, s.CostUSD, s.UsageQty, s.PeriodDate)
		}
		if err := r.pool.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("SaveUsageSnapshots: %w", err)
		}
	}
	return nil
}

// PruneUsageSnapshots deletes a connector's usage rows older than the
// retention window.
func (r *PGRepo) PruneUsageSnapshots(ctx context.Context, connectorID string, days int) error {
	const q = `DELETE FROM cost_usage_snapshots WHERE connector_id = $1 AND period_date < current_date - $2::int`
	if _, err := r.pool.Exec(ctx, q, connectorID, days); err != nil {
		return fmt.Errorf("PruneUsageSnapshots: %w", err)
	}
	return nil
}

// SaveUsageStatus upserts the outcome of a connector's latest usage query.
// A query that did not answer clears the window.
func (r *PGRepo) SaveUsageStatus(ctx context.Context, st UsageStatus) error {
	const q = `
INSERT INTO cost_usage_status (connector_id, outcome, attempt_at, window_start, window_end)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (connector_id)
DO UPDATE SET outcome = EXCLUDED.outcome, attempt_at = EXCLUDED.attempt_at,
              window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end`

	var start, end *time.Time
	if !st.WindowEnd.IsZero() {
		start, end = &st.WindowStart, &st.WindowEnd
	}
	if _, err := r.pool.Exec(ctx, q, st.ConnectorID, st.Outcome, st.AttemptAt, start, end); err != nil {
		return fmt.Errorf("SaveUsageStatus: %w", err)
	}
	return nil
}

// ListUsageStatuses returns every enabled connector's latest usage outcome.
func (r *PGRepo) ListUsageStatuses(ctx context.Context) ([]UsageStatus, error) {
	const q = `
SELECT s.connector_id::text, s.outcome, s.attempt_at, s.window_start, s.window_end
FROM cost_usage_status AS s
JOIN connectors AS c ON c.id = s.connector_id
WHERE c.enabled`

	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("ListUsageStatuses: %w", err)
	}
	defer rows.Close()
	var out []UsageStatus
	for rows.Next() {
		var (
			st         UsageStatus
			start, end *time.Time
		)
		if err := rows.Scan(&st.ConnectorID, &st.Outcome, &st.AttemptAt, &start, &end); err != nil {
			return nil, fmt.Errorf("ListUsageStatuses: scan: %w", err)
		}
		if start != nil && end != nil {
			st.WindowStart, st.WindowEnd = *start, *end
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ListUsageStatuses: rows: %w", err)
	}
	return out, nil
}

// listUsageTimeout bounds the usage read, which serve runs on a request path.
const listUsageTimeout = 10 * time.Second

// ListUsageWindow returns the enabled AWS connectors' usage rows inside each
// connector's last answered window. The window is at most the collector's 30
// days, so the read stays bounded however long the table has collected.
func (r *PGRepo) ListUsageWindow(ctx context.Context) ([]UsageSnapshot, error) {
	const q = `
SELECT u.connector_id, u.account_id, u.family, u.usage_type, u.cost_usd, u.usage_qty, u.period_date
FROM cost_usage_snapshots AS u
JOIN cost_usage_status AS s ON s.connector_id::text = u.connector_id
JOIN connectors AS c ON c.id = s.connector_id
WHERE c.enabled AND c.type = 'aws'
  AND u.period_date BETWEEN s.window_start AND s.window_end`

	qctx, cancel := context.WithTimeout(ctx, listUsageTimeout)
	defer cancel()
	rows, err := r.pool.Query(qctx, q)
	if err != nil {
		return nil, fmt.Errorf("ListUsageWindow: %w", err)
	}
	defer rows.Close()
	var out []UsageSnapshot
	for rows.Next() {
		var s UsageSnapshot
		if err := rows.Scan(&s.ConnectorID, &s.AccountID, &s.Family, &s.UsageType, &s.CostUSD, &s.UsageQty, &s.PeriodDate); err != nil {
			return nil, fmt.Errorf("ListUsageWindow: scan: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ListUsageWindow: rows: %w", err)
	}
	return out, nil
}

// UsageTypesSeen returns every usage type with positive stored spend in any
// account of an enabled AWS connector, whatever that connector's latest
// outcome, with its first day. The distinct usage types of the 90-day
// retention are few (one per region, operation and instance type).
func (r *PGRepo) UsageTypesSeen(ctx context.Context) ([]UsageTypeSeen, error) {
	const q = `
SELECT u.family, u.usage_type, min(u.period_date)
FROM cost_usage_snapshots AS u
JOIN connectors AS c ON c.id::text = u.connector_id
WHERE c.enabled AND c.type = 'aws' AND u.cost_usd > 0
GROUP BY u.family, u.usage_type`

	qctx, cancel := context.WithTimeout(ctx, listUsageTimeout)
	defer cancel()
	rows, err := r.pool.Query(qctx, q)
	if err != nil {
		return nil, fmt.Errorf("UsageTypesSeen: %w", err)
	}
	defer rows.Close()
	var out []UsageTypeSeen
	for rows.Next() {
		var s UsageTypeSeen
		if err := rows.Scan(&s.Family, &s.UsageType, &s.FirstDay); err != nil {
			return nil, fmt.Errorf("UsageTypesSeen: scan: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("UsageTypesSeen: rows: %w", err)
	}
	return out, nil
}

// AccountFirstSeen returns each account's first day with any current-basis
// spend still stored (cost_snapshots, every service): how much history the
// account has, whatever it spent on.
func (r *PGRepo) AccountFirstSeen(ctx context.Context) (map[string]time.Time, error) {
	const q = `
SELECT s.account_id, min(s.period_date)
FROM cost_snapshots AS s
JOIN connectors AS c ON c.id::text = s.connector_id
WHERE c.enabled AND c.type = 'aws' AND s.metric = $1 AND s.account_id <> ''
GROUP BY s.account_id`

	qctx, cancel := context.WithTimeout(ctx, listUsageTimeout)
	defer cancel()
	rows, err := r.pool.Query(qctx, q, CurrentMetric)
	if err != nil {
		return nil, fmt.Errorf("AccountFirstSeen: %w", err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var (
			acct  string
			first time.Time
		)
		if err := rows.Scan(&acct, &first); err != nil {
			return nil, fmt.Errorf("AccountFirstSeen: scan: %w", err)
		}
		out[acct] = first
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("AccountFirstSeen: rows: %w", err)
	}
	return out, nil
}
