-- +goose Up
-- The graph worker's "did the load set change" marker (internal/app/loadset).
-- load_set_version is the counter the worker remembers; load_set_writes holds
-- one row per writer: the intent recorded before its ClickHouse write, and the
-- digest of the row set it last wrote completely.
CREATE TABLE IF NOT EXISTS load_set_version (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0)
);
INSERT INTO load_set_version (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS load_set_writes (
    key text PRIMARY KEY,
    token text NOT NULL,
    open boolean NOT NULL,
    overlapped boolean NOT NULL DEFAULT false,
    digest bytea,
    seq bigint NOT NULL DEFAULT 0 CHECK (seq >= 0),
    opened_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS load_set_writes_open_idx ON load_set_writes (opened_at) WHERE open;

-- +goose Down
DROP TABLE IF EXISTS load_set_writes;
DROP TABLE IF EXISTS load_set_version;
