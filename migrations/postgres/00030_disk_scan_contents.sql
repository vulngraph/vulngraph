-- +goose Up
-- What a disk scan found in a volume's files: secret rules, paths, lines and
-- fingerprints (never a value) and known-malware hashes, latest per
-- (asset, volume). complete is false when a bound stopped the walk, so an empty
-- list is "none found" only where complete is true. The scanner pod writes it;
-- the worker's sync overlay turns it into exposed_secret assets and holds_secret
-- edges (internal/jobs/sync_diskscan.go). snapshot_id says which snapshot it
-- was read from.
CREATE TABLE IF NOT EXISTS disk_scan_contents (
    asset_id    text        NOT NULL,
    volume_ref  text        NOT NULL,
    run_id      text        NOT NULL,
    snapshot_id text        NOT NULL,
    hits        jsonb       NOT NULL,
    complete    boolean     NOT NULL,
    reason      text        NOT NULL,
    files       integer     NOT NULL,
    -- Language packages (npm, PyPI, RubyGems, Go) read from the same walk, and
    -- why some were not (package_gap, empty when none were missed).
    packages    jsonb       NOT NULL DEFAULT '[]'::jsonb,
    package_gap text        NOT NULL DEFAULT '',
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (asset_id, volume_ref)
);

-- +goose Down
DROP TABLE IF EXISTS disk_scan_contents;
