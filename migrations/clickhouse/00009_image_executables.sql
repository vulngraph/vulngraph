-- +goose Up
-- The executable paths of each scanned container image, recorded by the
-- image-vuln layer walk for runtime drift detection (ADR 103): an exec a
-- sensor reports in a container whose image does not hold that path is shown
-- as drift. Paths are stored as sorted 64-bit FNV-1a hashes
-- (internal/execpath), at most 65,536 per image. complete = 0 when the walk
-- stopped early or the image is over the cap; such a set can show a path is
-- present, never that it is absent, so drift for that image is unknown.
-- Context only: written by the image sweep, read by internal/app/runtimeevent,
-- which the scoring packages may not import. A running digest is re-scanned
-- at least daily, so a 30-day-old row belongs to an image nothing runs.
CREATE TABLE image_executables (
    image_id    String,
    path_hashes Array(UInt64),
    complete    UInt8,
    reason      String,
    scanned_at  DateTime64(3)
)
ENGINE = ReplacingMergeTree(scanned_at)
ORDER BY (image_id)
TTL toDateTime(scanned_at) + INTERVAL 30 DAY;

-- +goose Down
DROP TABLE image_executables;
