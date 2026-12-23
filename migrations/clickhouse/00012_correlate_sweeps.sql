-- +goose Up
-- Completion marker of a full correlation sweep, one row per rule that reads the
-- whole estate. view_version is the derivation version taken before the sweep
-- loaded its inventory view, so an asset last seen at or after it was not
-- evaluated by that sweep. completed_at is written only after the sweep's edges,
-- annotations and withdrawals all succeeded; a partial correlate never writes it.
-- A reader treats a marker older than the edge freshness window as no sweep.
CREATE TABLE correlate_sweeps (
    rule         LowCardinality(String),
    view_version DateTime64(9),
    completed_at DateTime64(9) DEFAULT now64(9)
)
ENGINE = ReplacingMergeTree(completed_at)
ORDER BY rule
TTL toDateTime(completed_at) + INTERVAL 7 DAY;

-- +goose Down
DROP TABLE correlate_sweeps;
