-- +goose Up
-- The scopes (AWS: regions and "global services") a connector's last sweep
-- left unread when its collection deadline cut it off, in the order the next
-- sweep should read them. The next sweep starts with them, so a sweep that
-- always ends at the deadline does not leave the same scopes unread every
-- time. A scheduling hint only: a lost row means the next sweep runs in the
-- plain order, and nothing here is read as evidence about the inventory.
CREATE TABLE connector_unread_scopes (
    connector_id uuid        PRIMARY KEY REFERENCES connectors (id) ON DELETE CASCADE,
    scopes       text[]      NOT NULL,
    recorded_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE connector_unread_scopes;
