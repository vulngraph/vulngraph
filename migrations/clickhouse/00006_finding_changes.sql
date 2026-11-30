-- +goose Up
-- The findings one observation batch changed, kept so enrichment can page them
-- by key instead of scanning every finding for drift. A batch is written once,
-- before its River job exists, and read only by that job; rows that are never
-- read (the enqueue was lost) expire, and the periodic drift sweep re-finds
-- those findings from the findings table itself.
CREATE TABLE finding_changes (
    batch      String,
    id         String,
    source     LowCardinality(String),
    changed_at DateTime64(3)
)
ENGINE = ReplacingMergeTree(changed_at)
ORDER BY (batch, id)
TTL toDateTime(changed_at) + INTERVAL 7 DAY;

-- +goose Down
DROP TABLE finding_changes;
