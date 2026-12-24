-- +goose Up
-- The decision fingerprint without its blast-radius membership. While no
-- correlation sweep is current the blast walk returns its seed alone, which
-- changes the full fingerprint though nothing about the finding did; a plan is
-- reused for that reason only when this half still matches. '' (an entry
-- written before this column) never matches, so such a plan is reasoned again.
ALTER TABLE reasoning_cache ADD COLUMN context_fingerprint text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN context_fingerprint;
