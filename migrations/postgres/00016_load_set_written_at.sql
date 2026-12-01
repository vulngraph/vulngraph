-- +goose Up
-- When the row set `digest` describes was last written to ClickHouse in full
-- (internal/app/loadset, Row.WrittenAt). A restamp may leave its write out, so
-- opened_at no longer says how old the stored liveness stamps are. NULL is
-- unknown: the key's next write is then made in full.
ALTER TABLE load_set_writes ADD COLUMN IF NOT EXISTS written_at timestamptz;

-- +goose Down
ALTER TABLE load_set_writes DROP COLUMN IF EXISTS written_at;
