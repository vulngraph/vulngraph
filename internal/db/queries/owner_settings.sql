-- name: GetOwnerSettings :one
-- pgx.ErrNoRows when nothing was ever saved: the empty configuration.
SELECT tag_keys, aliases, updated_by, updated_at FROM owner_settings WHERE id = 1;

-- name: GetOwnerSettingsForUpdate :one
-- The stored row under the lock the following Put takes in the same
-- transaction, so the audit row's before value is exact. pgx.ErrNoRows when
-- nothing was ever saved.
SELECT tag_keys, aliases, updated_by, updated_at FROM owner_settings WHERE id = 1 FOR UPDATE;

-- name: PutOwnerSettings :one
INSERT INTO owner_settings (id, tag_keys, aliases, updated_by, updated_at)
VALUES (1, @tag_keys, @aliases, @updated_by, now())
ON CONFLICT (id) DO UPDATE SET tag_keys = @tag_keys, aliases = @aliases, updated_by = @updated_by, updated_at = now()
RETURNING tag_keys, aliases, updated_by, updated_at;
