-- +goose Up
-- Image scans before #287 stamped provider 'kubernetes' on every package they
-- found. No package source writes that provider (the SBOM writes github, a VM
-- inventory aws, gcp or azure), and an image-scanned package now names none,
-- but #287 corrects a row only when a scan rewrites it, so by_provider kept
-- counting the old stamp. Clear it in place: provider is not in the sort key,
-- the update rewrites one column, and a second run matches nothing.
ALTER TABLE assets UPDATE provider = '' WHERE type = 'package' AND provider = 'kubernetes' SETTINGS mutations_sync = 2;

-- +goose Down
-- The stamp was a guess; there is nothing to restore.
SELECT 1;
