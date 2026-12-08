-- +goose Up
-- Runtime security events from sensors a customer already runs (Falco,
-- Tetragon), attached to the workload they are about. Context for people and
-- assistants only: the trust guard in internal/app/note stops the packages that
-- score, decide or suppress from importing internal/app/runtimeevent.
--
-- Bounded by construction. `rule_slot` is a stable hash of the rule name modulo
-- 32 and `slot` a stable hash of the event's identifying fields modulo 8; both
-- are key columns, so after merges at most 32 * 8 = 256 sample rows remain per
-- (asset_id, cluster, source, bucket_hour), whatever rule names a sender
-- invents: two rules that share a rule_slot share its 8 slots. Before a merge
-- more rows can exist. A redelivered event lands in the same slots and replaces
-- itself. asset_id is '' for an event that matched no asset, and the unmatched
-- events of one cluster, source and hour share one 256-row budget whatever pod
-- or rule they name. `rule` is a plain column, not a key column, so a new rule
-- name adds no row. Rows expire 7 days after the event, the same
-- runtimeevent.Retention the readers look back over. The sorting key starts with
-- asset_id, so lookups by asset prune on the primary key and need no skip index.
CREATE TABLE runtime_events (
    asset_id    String,
    cluster     LowCardinality(String),
    source      LowCardinality(String),
    rule        String,
    bucket_hour DateTime,
    rule_slot   UInt8,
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
    probe       String,
    dest_addr   String,
    dest_port   UInt16,
    protocol    String,
    path        String,
    ingested_at DateTime64(3)
)
ENGINE = ReplacingMergeTree(ingested_at)
ORDER BY (asset_id, cluster, source, bucket_hour, rule_slot, slot)
TTL toDateTime(observed_at) + INTERVAL 7 DAY;

-- +goose Down
DROP TABLE runtime_events;
