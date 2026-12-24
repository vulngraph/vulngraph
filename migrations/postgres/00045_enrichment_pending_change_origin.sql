-- +goose Up
-- When the cloud change behind a pending enrichment happened, in unix
-- milliseconds (its CloudTrail event time, as the change probe found it), so
-- the scoring worker can measure change-to-finding latency. 0 is no known
-- change: a periodic sweep, drift or re-enrichment, which is not measured.
ALTER TABLE enrichment_pending ADD COLUMN change_origin_ms bigint NOT NULL DEFAULT 0 CHECK (change_origin_ms >= 0);

-- +goose Down
ALTER TABLE enrichment_pending DROP COLUMN change_origin_ms;
