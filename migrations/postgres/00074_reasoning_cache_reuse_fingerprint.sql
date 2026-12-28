-- +goose Up
-- What a cached plan may be reused on when only member ids churned
-- (reasoncache.ReuseFingerprint): the evidence fingerprint plus what the
-- prompt states that is not evidence of its own (the must-fix class), so a
-- class change reasons the plan again without being a new decision. ''
-- (a row written before this column) matches nothing, so such a row is
-- reasoned again rather than reused.
ALTER TABLE reasoning_cache ADD COLUMN reuse_fingerprint text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN reuse_fingerprint;
