-- +goose Up
-- A read of the findings written since a moment (synced_at > t) has no key to
-- prune by: findings is ordered by (source, id) and has no partition key, so
-- without this index it reads synced_at for every row of the table (ClickHouse
-- Cloud's automatic statistics prune whole merged parts, a self-hosted server
-- prunes nothing). The minmax index lets it skip every granule written before
-- t. The enrich state projection's delta refresh reads this way (ADR 115).
ALTER TABLE findings ADD INDEX IF NOT EXISTS idx_synced_at synced_at TYPE minmax GRANULARITY 1;
ALTER TABLE findings MATERIALIZE INDEX idx_synced_at SETTINGS mutations_sync = 1;

-- +goose Down
ALTER TABLE findings DROP INDEX IF EXISTS idx_synced_at;
