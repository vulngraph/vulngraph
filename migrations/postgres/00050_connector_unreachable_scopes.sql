-- +goose Up
-- Since when each of a connector's collection scopes (AWS: a region) has been
-- unreachable from the collector's network on every sweep. A sweep that finds
-- the scope unreachable keeps the row (inserting it the first time); a sweep
-- that reads it, or reaches it, deletes it. A scope is excluded as unreachable
-- only once its row is DefaultStaleAfter old, so one transient dial failure
-- never excludes a region. A lost row delays an exclusion, never causes one.
CREATE TABLE connector_unreachable_scopes (
    connector_id uuid        NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
    scope        text        NOT NULL,
    since        timestamptz NOT NULL,
    PRIMARY KEY (connector_id, scope)
);

-- +goose Down
DROP TABLE connector_unreachable_scopes;
