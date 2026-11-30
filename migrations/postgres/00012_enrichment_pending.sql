-- +goose Up
CREATE SEQUENCE enrichment_pending_revision;
CREATE TABLE enrichment_pending_shards (
    shard smallint PRIMARY KEY CHECK (shard BETWEEN 0 AND 63),
    rows_pending integer NOT NULL DEFAULT 0 CHECK (rows_pending BETWEEN 0 AND 512),
    bytes_pending integer NOT NULL DEFAULT 0 CHECK (bytes_pending BETWEEN 0 AND 1048576)
);
INSERT INTO enrichment_pending_shards (shard) SELECT generate_series(0, 63);
CREATE TABLE enrichment_pending (
    finding_id text PRIMARY KEY CHECK (finding_id <> ''),
    source text NOT NULL,
    shard smallint NOT NULL REFERENCES enrichment_pending_shards(shard),
    priority smallint NOT NULL CHECK (priority BETWEEN 1 AND 4),
    revision bigint NOT NULL DEFAULT nextval('enrichment_pending_revision')
);
CREATE INDEX enrichment_pending_work ON enrichment_pending (shard, priority, revision);
CREATE TABLE enrichment_scan_progress (
    mode text PRIMARY KEY CHECK (mode IN ('backfill', 'drift')),
    cursor_value text NOT NULL DEFAULT '',
    revision bigint NOT NULL DEFAULT 0
);
INSERT INTO enrichment_scan_progress (mode) VALUES ('backfill'), ('drift');

-- +goose Down
DROP TABLE enrichment_scan_progress;
DROP TABLE enrichment_pending;
DROP TABLE enrichment_pending_shards;
DROP SEQUENCE enrichment_pending_revision;
