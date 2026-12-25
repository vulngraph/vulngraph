-- +goose Up
-- The reasoning LogicVersion each cached plan was decided under. The
-- fingerprint is a hash, so the version it carries cannot be read back from
-- it, and a finding whose inputs never change is never re-decided: its plan
-- outlives every LogicVersion bump and was served as current reasoning. With
-- the version stored, a read shows an older plan as stale and queues it for a
-- fresh decision. Rows written before this column read '' (an unrecorded
-- version, so stale).
ALTER TABLE reasoning_cache ADD COLUMN logic_version text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN logic_version;
