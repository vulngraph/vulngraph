-- name: ListDriftMutes :many
SELECT * FROM drift_mutes WHERE expires_at > now() ORDER BY created_at DESC, id;

-- name: PruneExpiredDriftMutes :exec
DELETE FROM drift_mutes WHERE expires_at <= now();

-- name: LockDriftMutes :exec
SELECT pg_advisory_xact_lock(hashtext('drift_mutes'));

-- name: CountActiveDriftMutes :one
SELECT count(*) FROM drift_mutes WHERE expires_at > now();

-- name: CreateDriftMute :one
INSERT INTO drift_mutes (kind, asset_type, provider, account_id, region, name, name_mask, name_glob, reason, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING *;

-- name: DeleteDriftMute :execrows
DELETE FROM drift_mutes WHERE id = $1;
