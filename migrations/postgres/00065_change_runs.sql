-- +goose Up
-- One row per connector sync run (internal/jobs/change_runs.go), keyed
-- by its River job id, so the pipeline stages after the sync can measure
-- graph_change_latency_seconds from the run's change origin and log the run
-- id: origin is cloudtrail, webhook or sync, origin_ms the change time in
-- unix milliseconds (the CloudTrail event, the webhook's arrival, or the
-- sync's start). synced_at is set when the run wrote changed assets,
-- correlated_at when a partial correlate covering them completed, visible_at
-- when a graph rebuild that read the load-set marker after synced_at finished. Rows are kept
-- for a day; a stage reached later is not measured.
CREATE TABLE IF NOT EXISTS change_runs (
    run_id        bigint PRIMARY KEY,
    connector_id  text NOT NULL,
    origin        text NOT NULL,
    origin_ms     bigint NOT NULL CHECK (origin_ms > 0),
    created_at    timestamptz NOT NULL DEFAULT now(),
    synced_at     timestamptz,
    correlated_at timestamptz,
    visible_at    timestamptz
);
CREATE INDEX IF NOT EXISTS change_runs_created_at ON change_runs (created_at);
CREATE INDEX IF NOT EXISTS change_runs_awaiting_graph ON change_runs (synced_at)
    WHERE synced_at IS NOT NULL AND visible_at IS NULL;

-- The sync run behind a pending correlate row and its change origin (kind
-- and unix milliseconds; '' and 0 when none). A re-invalidation keeps a
-- measured origin (cloudtrail, webhook) over a sync's own start, and the
-- earlier one of the same kind.
ALTER TABLE correlate_pending ADD COLUMN IF NOT EXISTS run_id bigint NOT NULL DEFAULT 0;
ALTER TABLE correlate_pending ADD COLUMN IF NOT EXISTS run_origin text NOT NULL DEFAULT '';
ALTER TABLE correlate_pending ADD COLUMN IF NOT EXISTS run_origin_ms bigint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE correlate_pending DROP COLUMN IF EXISTS run_origin_ms;
ALTER TABLE correlate_pending DROP COLUMN IF EXISTS run_origin;
ALTER TABLE correlate_pending DROP COLUMN IF EXISTS run_id;
DROP TABLE IF EXISTS change_runs;
