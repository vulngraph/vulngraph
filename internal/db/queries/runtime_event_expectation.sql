-- name: UpsertRuntimeEventExpectation :one
-- A proposed mark never replaces a confirmed one that has not expired: the
-- conflict update is skipped and no row comes back.
INSERT INTO runtime_event_expectations (asset_id, source, rule, reason, set_by, author_kind, status, set_at, expires_at, confirmed_by, confirmed_at)
VALUES (@asset_id::text, @source::text, @rule::text, @reason::text, @set_by::text, @author_kind::text, @status::text, @now::timestamptz, @expires_at::timestamptz,
        @confirmed_by::text, sqlc.narg('confirmed_at')::timestamptz)
ON CONFLICT (asset_id, source, rule) DO UPDATE
SET reason = EXCLUDED.reason, set_by = EXCLUDED.set_by, author_kind = EXCLUDED.author_kind, status = EXCLUDED.status,
    set_at = GREATEST(EXCLUDED.set_at, runtime_event_expectations.set_at + interval '1 microsecond'), expires_at = EXCLUDED.expires_at, confirmed_by = EXCLUDED.confirmed_by, confirmed_at = EXCLUDED.confirmed_at
WHERE EXCLUDED.status = 'confirmed'
   OR runtime_event_expectations.status <> 'confirmed'
   OR runtime_event_expectations.expires_at <= @now::timestamptz
RETURNING *;

-- name: GetRuntimeEventExpectation :one
SELECT * FROM runtime_event_expectations
WHERE asset_id = $1 AND source = $2 AND rule = $3;

-- name: ListRuntimeEventExpectations :many
SELECT * FROM runtime_event_expectations
WHERE asset_id = ANY(@asset_ids::text[])
ORDER BY asset_id, source, rule;

-- name: ConfirmRuntimeEventExpectation :one
UPDATE runtime_event_expectations
SET status = 'confirmed', confirmed_by = @confirmed_by::text, confirmed_at = @now::timestamptz
WHERE asset_id = @asset_id::text AND source = @source::text AND rule = @rule::text
  AND set_at = @reviewed::timestamptz AND status = 'proposed' AND expires_at > @now::timestamptz
RETURNING *;

-- name: DeleteRuntimeEventExpectation :execrows
DELETE FROM runtime_event_expectations
WHERE asset_id = $1 AND source = $2 AND rule = $3;
