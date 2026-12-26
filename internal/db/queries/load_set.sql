-- name: GetLoadSetState :one
-- read_at is the database clock at the read, the clock change_runs.synced_at
-- is stamped on, so the two compare without skew.
SELECT version, EXISTS (SELECT 1 FROM load_set_writes WHERE open)::boolean AS writes_open,
    now()::timestamptz AS read_at
FROM load_set_version WHERE id;

-- name: LockLoadSetVersion :one
SELECT version FROM load_set_version WHERE id FOR UPDATE;

-- name: BumpLoadSetVersion :exec
UPDATE load_set_version SET version = version + 1 WHERE id;

-- name: GetLoadSetWrite :one
SELECT token, open, overlapped, digest, seq, opened_at, written_at FROM load_set_writes WHERE key = @key;

-- name: UpsertLoadSetWrite :exec
INSERT INTO load_set_writes (key, token, open, overlapped, digest, seq, opened_at, written_at)
VALUES (@key, @token, @open, @overlapped, sqlc.narg(digest), @seq, @opened_at, sqlc.narg(written_at))
ON CONFLICT (key) DO UPDATE SET token = EXCLUDED.token, open = EXCLUDED.open,
    overlapped = EXCLUDED.overlapped, digest = EXCLUDED.digest, seq = EXCLUDED.seq,
    opened_at = EXCLUDED.opened_at, written_at = EXCLUDED.written_at;

-- name: DeleteLoadSetWrite :exec
DELETE FROM load_set_writes WHERE key = @key;

-- name: InvalidateLoadSetDigests :exec
UPDATE load_set_writes SET digest = NULL, overlapped = overlapped OR open;

-- name: ReapLoadSetWrites :execrows
DELETE FROM load_set_writes WHERE open AND opened_at < @before;
