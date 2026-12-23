-- +goose Up
-- Completion marker of a full correlation sweep, one row per rule that reads the
-- whole estate. view_version is the derivation version taken before the sweep
-- loaded its inventory view; completed_at is written only after the sweep's
-- edges, annotations and withdrawals all succeeded, and a partial correlate never
-- writes it. The asset API answers "no internet exposure" for an asset only when
-- the newest marker is inside the edge freshness window and the asset's row was
-- written, by the writer's clock with a skew margin, before view_version;
-- otherwise the answer is unknown.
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
