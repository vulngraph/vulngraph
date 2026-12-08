-- +goose Up
-- Runtime security events from sensors a customer already runs (Falco,
-- Tetragon), attached to the workload they are about. Context for people and
-- assistants only: nothing that scores, decides or suppresses reads this table.
--
-- Bounded by construction. `slot` is a stable hash of the event's identifying
-- fields modulo 8 and is the last key column, so at most 8 sample rows are kept
-- per (asset_id, cluster, source, rule, bucket_hour). A redelivered event lands
-- in the same slot and replaces itself; a flood of one rule on one workload
-- replaces samples instead of growing the table. asset_id is '' for an event
-- that matched no asset. Rows expire 30 days after the event. The sorting key
-- starts with asset_id, so lookups by asset prune on the primary key and need
-- no skip index.
CREATE TABLE runtime_events (
    asset_id    String,
    cluster     LowCardinality(String),
    source      LowCardinality(String),
    rule        String,
    bucket_hour DateTime,
    slot        UInt8,
    observed_at DateTime64(3),
    severity    LowCardinality(String),
    namespace   String,
    pod         String,
    container   String,
    image       String,
    node        String,
    binary      String,
    args        String,
    message     String,
    ingested_at DateTime64(3)
)
ENGINE = ReplacingMergeTree(ingested_at)
ORDER BY (asset_id, cluster, source, rule, bucket_hour, slot)
TTL toDateTime(observed_at) + INTERVAL 30 DAY;

-- +goose Down
DROP TABLE runtime_events;
