-- +goose Up
-- The demo connector reads a disk image bundled with Vulngraph, which is not a
-- cloud snapshot; its results carry their own snapshot source.
ALTER TABLE disk_scan_volumes DROP CONSTRAINT disk_scan_volumes_snapshot_source_check;
ALTER TABLE disk_scan_volumes ADD CONSTRAINT disk_scan_volumes_snapshot_source_check
    CHECK (snapshot_source IN ('', 'reused', 'created', 'image_baseline', 'bundled_image'));

-- +goose Down
UPDATE disk_scan_volumes SET snapshot_source = 'reused' WHERE snapshot_source = 'bundled_image';
ALTER TABLE disk_scan_volumes DROP CONSTRAINT disk_scan_volumes_snapshot_source_check;
ALTER TABLE disk_scan_volumes ADD CONSTRAINT disk_scan_volumes_snapshot_source_check
    CHECK (snapshot_source IN ('', 'reused', 'created', 'image_baseline'));
