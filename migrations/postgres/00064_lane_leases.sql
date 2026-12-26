-- +goose Up
-- One row per singleton job lane (correlate, reenrich, dangling, adjudicate,
-- drift, feeds, maintain) while a job on it runs (internal/jobs/lane_lease.go).
-- The holder renews expires_at while it works and deletes the row when it
-- finishes; a holder that vanished stops renewing, and the next job on the lane
-- takes the lease over once expires_at has passed. So even two control
-- processes overlapping during a deploy run one job per lane at a time.
CREATE TABLE IF NOT EXISTS lane_leases (
    lane        text PRIMARY KEY,
    holder      text NOT NULL,
    job_id      bigint NOT NULL,
    acquired_at timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS lane_leases;
