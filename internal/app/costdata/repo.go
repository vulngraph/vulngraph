package costdata

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGRepo implements Repo on Postgres using raw pgx queries.
// costdata is too thin to warrant sqlcgen scaffolding; direct pgx is fine.
type PGRepo struct {
	pool *pgxpool.Pool
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool} }

// SaveSnapshots upserts a batch of cost snapshots on the current basis.
// Conflicts on (connector_id, account_id, service, period_date) are
// overwritten so re-runs are idempotent, and a row of an earlier basis under
// the same key is replaced.
func (r *PGRepo) SaveSnapshots(ctx context.Context, snaps []CostSnapshot) error {
	if len(snaps) == 0 {
		return nil
	}
	const q = `
INSERT INTO cost_snapshots (connector_id, account_id, service, cost_usd, period_date, metric)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (connector_id, account_id, service, period_date)
DO UPDATE SET cost_usd = EXCLUDED.cost_usd, metric = EXCLUDED.metric, collected_at = now()`

	// One transaction, one round trip: a batch cut short writes none of its
	// rows. The service sizes the batches (snapshotWriteChunk).
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("SaveSnapshots: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := &pgx.Batch{}
	for _, s := range snaps {
		batch.Queue(q, s.ConnectorID, s.AccountID, s.Service, s.CostUSD, s.PeriodDate, CurrentMetric)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("SaveSnapshots: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("SaveSnapshots: commit: %w", err)
	}
	return nil
}

// PruneSnapshots deletes a connector's snapshots older than the retention
// window, so the table stays bounded.
func (r *PGRepo) PruneSnapshots(ctx context.Context, connectorID string, days int) error {
	const q = `DELETE FROM cost_snapshots WHERE connector_id = $1 AND period_date < current_date - $2::int`
	if _, err := r.pool.Exec(ctx, q, connectorID, days); err != nil {
		return fmt.Errorf("PruneSnapshots: %w", err)
	}
	return nil
}

// AWSConnectors returns every enabled AWS connector: the accounts whose spend
// the Cost page must account for, collected or not.
func (r *PGRepo) AWSConnectors(ctx context.Context) ([]ConnectorRef, error) {
	const q = `SELECT id::text, name FROM connectors WHERE enabled AND type = 'aws' ORDER BY name, id`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("AWSConnectors: %w", err)
	}
	defer rows.Close()
	var out []ConnectorRef
	for rows.Next() {
		var c ConnectorRef
		if err := rows.Scan(&c.ID, &c.Name); err != nil {
			return nil, fmt.Errorf("AWSConnectors: scan: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("AWSConnectors: rows: %w", err)
	}
	return out, nil
}

// SnapshotCounts returns, per enabled connector, how many cost snapshots are
// stored and when the newest was collected. Cheap aggregate over a small table;
// it is the durable half of the "is cost collection working" answer, so the UI
// can say "never collected" instead of "no anomalies". A disabled or deleted
// connector's rows are not reported: nothing collects for it any more.
func (r *PGRepo) SnapshotCounts(ctx context.Context) (map[string]SnapshotCount, error) {
	const q = `
SELECT s.connector_id, count(*)::bigint, max(s.collected_at) FILTER (WHERE s.metric = $1), max(s.period_date) FILTER (WHERE s.metric = $1)
FROM cost_snapshots AS s
JOIN connectors AS c ON c.id::text = s.connector_id
WHERE c.enabled
GROUP BY s.connector_id`

	rows, err := r.pool.Query(ctx, q, CurrentMetric)
	if err != nil {
		return nil, fmt.Errorf("SnapshotCounts: %w", err)
	}
	defer rows.Close()

	out := map[string]SnapshotCount{}
	for rows.Next() {
		var (
			connectorID string
			n           int64
			last        *time.Time
			period      *time.Time
		)
		if err := rows.Scan(&connectorID, &n, &last, &period); err != nil {
			return nil, fmt.Errorf("SnapshotCounts: scan: %w", err)
		}
		c := SnapshotCount{Rows: int(n)}
		if last != nil {
			c.LastCollectedAt = *last
		}
		if period != nil {
			c.LatestPeriod = *period
		}
		out[connectorID] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("SnapshotCounts: rows: %w", err)
	}
	return out, nil
}

// SaveStatus upserts the outcome of a connector's latest collection attempt.
func (r *PGRepo) SaveStatus(ctx context.Context, st CollectStatus) error {
	const q = `
INSERT INTO cost_collect_status (connector_id, account_id, outcome, fetched, attempt_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (connector_id)
DO UPDATE SET account_id = EXCLUDED.account_id, outcome = EXCLUDED.outcome,
              fetched = EXCLUDED.fetched, attempt_at = EXCLUDED.attempt_at`

	var attemptAt *time.Time
	if !st.AttemptAt.IsZero() {
		attemptAt = &st.AttemptAt
	}
	if _, err := r.pool.Exec(ctx, q,
		st.ConnectorID, st.AccountID, st.Outcome, st.Fetched, attemptAt,
	); err != nil {
		return fmt.Errorf("SaveStatus: %w", err)
	}
	return nil
}

// MarkNotAttempted records that a run ended before reaching these connectors.
// Only the outcome changes: attempt_at keeps the last real attempt, which is
// what puts these connectors first in the next run.
func (r *PGRepo) MarkNotAttempted(ctx context.Context, connectorIDs []string) error {
	const q = `
INSERT INTO cost_collect_status (connector_id, account_id, outcome, fetched, attempt_at)
SELECT id, '', $2, 0, NULL FROM unnest($1::uuid[]) AS id
ON CONFLICT (connector_id) DO UPDATE SET outcome = EXCLUDED.outcome`

	if _, err := r.pool.Exec(ctx, q, connectorIDs, OutcomeNotAttempted); err != nil {
		return fmt.Errorf("MarkNotAttempted: %w", err)
	}
	return nil
}

// ListStatuses returns every enabled connector's latest stored collection
// attempt. Deleted connectors' rows are gone (ON DELETE CASCADE); disabled
// connectors' rows are kept but not reported.
func (r *PGRepo) ListStatuses(ctx context.Context) ([]CollectStatus, error) {
	const q = `
SELECT s.connector_id::text, s.account_id, s.outcome, s.fetched, s.attempt_at
FROM cost_collect_status AS s
JOIN connectors AS c ON c.id = s.connector_id
WHERE c.enabled`

	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("ListStatuses: %w", err)
	}
	defer rows.Close()

	var out []CollectStatus
	for rows.Next() {
		var (
			st        CollectStatus
			fetched   int32
			attemptAt *time.Time
		)
		if err := rows.Scan(&st.ConnectorID, &st.AccountID, &st.Outcome, &fetched, &attemptAt); err != nil {
			return nil, fmt.Errorf("ListStatuses: scan: %w", err)
		}
		st.Fetched = int(fetched)
		if attemptAt != nil {
			st.AttemptAt = *attemptAt
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ListStatuses: rows: %w", err)
	}
	return out, nil
}

// SaveRun records whether the worker's collection is switched on, as of now.
func (r *PGRepo) SaveRun(ctx context.Context, run RunState) error {
	const q = `
INSERT INTO cost_collect_run (id, enabled, ran_at) VALUES (true, $1, $2)
ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, ran_at = EXCLUDED.ran_at`

	if _, err := r.pool.Exec(ctx, q, run.Enabled, run.RanAt); err != nil {
		return fmt.Errorf("SaveRun: %w", err)
	}
	return nil
}

// LoadRun returns the last recorded run. Known is false when none was recorded.
func (r *PGRepo) LoadRun(ctx context.Context) (RunState, error) {
	const q = `SELECT enabled, ran_at FROM cost_collect_run WHERE id`

	var run RunState
	err := r.pool.QueryRow(ctx, q).Scan(&run.Enabled, &run.RanAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return RunState{}, nil
	case err != nil:
		return RunState{}, fmt.Errorf("LoadRun: %w", err)
	}
	run.Known = true
	return run, nil
}

// ListRecent returns a connector's current-basis snapshots from the last N
// days, one per account, service and day, newest first.
func (r *PGRepo) ListRecent(ctx context.Context, connectorID string, days int) ([]CostSnapshot, error) {
	const q = `
SELECT id, connector_id, account_id, service, cost_usd, period_date, collected_at
FROM cost_snapshots
WHERE connector_id = $1
  AND period_date >= (current_date - ($2::int * interval '1 day'))::date
  AND metric = $3
ORDER BY period_date DESC, service, account_id`

	rows, err := r.pool.Query(ctx, q, connectorID, days, CurrentMetric)
	if err != nil {
		return nil, fmt.Errorf("ListRecent: %w", err)
	}
	defer rows.Close()

	var out []CostSnapshot
	for rows.Next() {
		var s CostSnapshot
		var costUSD float64
		var periodDate time.Time
		if err := rows.Scan(
			&s.ID, &s.ConnectorID, &s.AccountID, &s.Service,
			&costUSD, &periodDate, &s.CollectedAt,
		); err != nil {
			return nil, fmt.Errorf("ListRecent: scan: %w", err)
		}
		s.CostUSD = costUSD
		s.PeriodDate = periodDate
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ListRecent: rows: %w", err)
	}
	return out, nil
}

// listWindowTimeout bounds the summary read, a request path.
const listWindowTimeout = 10 * time.Second

// ListWindow returns every enabled AWS connector's current-basis snapshots
// for the `days` days ending at the newest day any of them stored. Anchoring
// on stored data, not the clock, keeps a stalled collection visible as a stale
// window end instead of an empty window. Only the retention window is ever
// scanned (cost_snapshots_period serves the bound), so the read stays small
// however long the table has been collecting.
func (r *PGRepo) ListWindow(ctx context.Context, days int) ([]CostSnapshot, error) {
	const q = `
WITH enabled AS (
    SELECT s.connector_id, s.account_id, s.service, s.cost_usd, s.period_date, s.collected_at
    FROM cost_snapshots AS s
    JOIN connectors AS c ON c.id::text = s.connector_id
    WHERE c.enabled AND c.type = 'aws'
      AND s.metric = $2
      AND s.period_date >= current_date - $3::int
)
SELECT connector_id, account_id, service, cost_usd, period_date, collected_at
FROM enabled
WHERE period_date > (SELECT max(period_date) FROM enabled) - $1::int`

	qctx, cancel := context.WithTimeout(ctx, listWindowTimeout)
	defer cancel()
	rows, err := r.pool.Query(qctx, q, days, CurrentMetric, SnapshotRetentionDays)
	if err != nil {
		return nil, fmt.Errorf("ListWindow: %w", err)
	}
	defer rows.Close()

	var out []CostSnapshot
	for rows.Next() {
		var s CostSnapshot
		if err := rows.Scan(&s.ConnectorID, &s.AccountID, &s.Service, &s.CostUSD, &s.PeriodDate, &s.CollectedAt); err != nil {
			return nil, fmt.Errorf("ListWindow: scan: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ListWindow: rows: %w", err)
	}
	return out, nil
}

// DetectAnomalies returns services where the most recent day's cost is more than
// 2× the 7-day rolling average AND the absolute delta exceeds $5.
func (r *PGRepo) DetectAnomalies(ctx context.Context, connectorID string) ([]CostAnomaly, error) {
	// Postgres does not allow window functions inside FILTER clauses of aggregates.
	// Fix: pre-compute max(period_date) per service in a CTE, then use plain
	// column comparison in FILTER instead of max(...) OVER (PARTITION BY ...).
	const q = `
WITH recent AS (
    SELECT service, period_date, sum(cost_usd) AS cost_usd
    FROM cost_snapshots
    WHERE connector_id = $1
      AND period_date >= (current_date - interval '8 days')::date
      AND metric = $2
    GROUP BY service, period_date
),
max_dates AS (
    SELECT service, max(period_date) AS latest_date
    FROM recent
    GROUP BY service
),
rolling AS (
    SELECT
        r.service,
        m.latest_date,
        max(r.cost_usd) FILTER (WHERE r.period_date = m.latest_date) AS latest_cost,
        avg(r.cost_usd) FILTER (WHERE r.period_date < m.latest_date)  AS rolling_avg
    FROM recent r
    JOIN max_dates m ON m.service = r.service
    GROUP BY r.service, m.latest_date
)
SELECT service, latest_date, latest_cost, rolling_avg,
       (latest_cost - rolling_avg) AS delta
FROM rolling
WHERE rolling_avg > 0
  AND latest_cost > 2 * rolling_avg
  AND (latest_cost - rolling_avg) > 5
ORDER BY (latest_cost - rolling_avg) DESC`

	rows, err := r.pool.Query(ctx, q, connectorID, CurrentMetric)
	if err != nil {
		return nil, fmt.Errorf("DetectAnomalies: %w", err)
	}
	defer rows.Close()

	var out []CostAnomaly
	for rows.Next() {
		var a CostAnomaly
		var latestDate time.Time
		if err := rows.Scan(
			&a.Service, &latestDate, &a.LatestCostUSD, &a.RollingAvgUSD, &a.DeltaUSD,
		); err != nil {
			return nil, fmt.Errorf("DetectAnomalies: scan: %w", err)
		}
		a.ConnectorID = connectorID
		a.PeriodDate = latestDate
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("DetectAnomalies: rows: %w", err)
	}
	return out, nil
}
