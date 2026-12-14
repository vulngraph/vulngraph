-- +goose Up
-- The Docker images a volume's engine holds, by registry digest (read from the
-- engine's image list, not by running anything), and why some were left out
-- (image_gap, empty when none were). The worker's sync overlay turns them into
-- container_image assets joined to the VM by runs_image edges.
ALTER TABLE disk_scan_contents
    ADD COLUMN IF NOT EXISTS images    jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS image_gap text  NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE disk_scan_contents
    DROP COLUMN IF EXISTS image_gap,
    DROP COLUMN IF EXISTS images;
