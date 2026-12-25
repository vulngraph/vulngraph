-- +goose Up
-- The reads the connector's collector found not offered where it looked
-- (AWS: a service, or one listing of one, that a region does not run), each
-- "<region>/<what>". Not applicable: neither a coverage gap nor a clean read.
-- A sync replaces the entries of the regions it read and keeps the rest, so a
-- region one sync could not reach keeps what it was last found to offer.
ALTER TABLE connectors ADD COLUMN not_offered text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE connectors DROP COLUMN not_offered;
