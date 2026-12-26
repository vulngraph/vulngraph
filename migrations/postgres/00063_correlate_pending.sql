-- +goose Up
-- Partial-correlate invalidations waiting for the correlate coalescer
-- (internal/jobs/correlate_coalescer.go). A sync completion upserts the asset
-- ids it changed; the coalescer on the control process claims them and
-- enqueues one partial correlate for the burst, in the same transaction, so a
-- crash of either side loses nothing. first_seen_at bounds how long a batch
-- may wait (the coalescer's maximum wait); last_seen_at is moved by every
-- re-invalidation and drives the quiet period.
CREATE TABLE IF NOT EXISTS correlate_pending (
    asset_id      text PRIMARY KEY,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS correlate_pending;
