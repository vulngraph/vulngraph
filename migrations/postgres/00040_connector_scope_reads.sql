-- +goose Up
-- When each of a connector's collection scopes (AWS: a region, or "global
-- services") was last read in full, i.e. without its sweep's deadline cutting
-- it off. Each sweep reads the least recently read scopes first, so a sweep
-- that always ends at the deadline still reads every scope in turn. A
-- scheduling order only: a lost row makes that scope read first, and nothing
-- here is evidence about the inventory.
CREATE TABLE connector_scope_reads (
    connector_id uuid        NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
    scope        text        NOT NULL,
    read_at      timestamptz NOT NULL,
    PRIMARY KEY (connector_id, scope)
);

-- +goose Down
DROP TABLE connector_scope_reads;
