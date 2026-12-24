-- +goose Up
-- The OSV refresh skips a package for a week after its scan. Two matching
-- changes need every package asked again now rather than within that week:
-- an unsourced dpkg binary keeps only advisories that enumerate its version
-- (osv.ShippedUnder), and the findings that binary-name question raised before
-- are reconciled against its answer. Clearing the stamps makes the next refresh
-- re-query the whole inventory once; OSV is keyless and unmetered.
DELETE FROM osv_scanned_packages;

-- +goose Down
-- Nothing to restore: the stamps are a cache the next refresh rebuilds.
SELECT 1;
