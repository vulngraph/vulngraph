-- +goose Up
-- The advisory refreshes moved from the enrich queue to the advisories queue,
-- but River fetches by queue, so rows inserted before the move stayed on enrich:
-- refresh_osv kept running on the enrich pool, snoozing on memory pressure
-- without end, and holding its run lock against the copies on advisories.
-- Unfinished rows follow their kind to the queue it now routes to. A running row
-- is moved too: River finishes it by id, and its snooze then lands on advisories.
-- River may not exist yet on a fresh install: its migrations run separately.
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('river_job') IS NOT NULL THEN
        UPDATE river_job SET queue = 'advisories'
        WHERE queue = 'enrich'
          AND kind IN ('refresh_osv', 'refresh_osv_malfeed', 'refresh_distro_advisories',
                       'refresh_vm_vuln', 'refresh_base_images')
          -- Compare text so an older enum without 'pending' does not abort.
          AND state::text IN ('available', 'scheduled', 'retryable', 'running', 'pending');
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- The kinds route to advisories; moving rows back would strand them again.
SELECT 1;
