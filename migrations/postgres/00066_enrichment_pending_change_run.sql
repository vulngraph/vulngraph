-- +goose Up
-- The change behind a pending enrichment beside change_origin_ms: the sync
-- run (its River job id, change_runs.run_id), the origin's kind (cloudtrail,
-- webhook or sync) and the connector, so scoring can label and log the
-- change without a lookup. 0 and '' when none. They move with the origin:
-- a re-admission keeps a measured origin (cloudtrail, webhook) over a sync's
-- own start, and the earlier one of the same kind (enrichwork.preferChange).
-- A row admitted before this migration with an origin has kind '', which was
-- a CloudTrail one: the only origin carried then.
ALTER TABLE enrichment_pending ADD COLUMN IF NOT EXISTS change_run_id bigint NOT NULL DEFAULT 0 CHECK (change_run_id >= 0);
ALTER TABLE enrichment_pending ADD COLUMN IF NOT EXISTS change_origin text NOT NULL DEFAULT '';
ALTER TABLE enrichment_pending ADD COLUMN IF NOT EXISTS change_connector_id text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE enrichment_pending DROP COLUMN IF EXISTS change_connector_id;
ALTER TABLE enrichment_pending DROP COLUMN IF EXISTS change_origin;
ALTER TABLE enrichment_pending DROP COLUMN IF EXISTS change_run_id;
