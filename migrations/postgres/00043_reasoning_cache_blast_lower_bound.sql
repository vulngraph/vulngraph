-- +goose Up
-- A decision's blast radius is a lower bound when its walk held an AWS IAM role
-- or user, whose data-plane and out-of-inventory assume grants the graph does
-- not model. The governance queue and its notifications read the stored count,
-- so they need the flag to say "at least N". false (an entry written before
-- this column) reads as a plain count, as it was shown before.
ALTER TABLE reasoning_cache ADD COLUMN blast_radius_lower_bound boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN blast_radius_lower_bound;
