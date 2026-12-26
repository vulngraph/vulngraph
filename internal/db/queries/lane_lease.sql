-- name: AcquireLaneLease :execrows
-- Takes the lane when it is free or its lease has expired; a live lease held
-- by another job affects no row.
INSERT INTO lane_leases (lane, holder, job_id, acquired_at, expires_at)
VALUES (@lane, @holder, @job_id, now(), now() + make_interval(secs => @ttl_seconds::float8))
ON CONFLICT (lane) DO UPDATE SET
    holder = EXCLUDED.holder,
    job_id = EXCLUDED.job_id,
    acquired_at = EXCLUDED.acquired_at,
    expires_at = EXCLUDED.expires_at
WHERE lane_leases.expires_at <= now();

-- name: RenewLaneLease :execrows
-- No row means the lease expired and another job took the lane over.
UPDATE lane_leases SET expires_at = now() + make_interval(secs => @ttl_seconds::float8)
WHERE lane = @lane AND holder = @holder;

-- name: ReleaseLaneLease :exec
DELETE FROM lane_leases WHERE lane = @lane AND holder = @holder;
