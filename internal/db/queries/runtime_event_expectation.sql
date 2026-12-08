-- name: LockRuntimeEventExpectations :exec
-- Serialises writes to one asset's marks, so the per-asset cap is counted and
-- inserted one writer at a time.
SELECT pg_advisory_xact_lock(hashtextextended('runtime_event_expectations:' || @asset_id::text, 0));

-- name: PruneRuntimeEventProposals :exec
-- Proposals nobody confirmed that lapsed before the cutoff. Confirmed marks stay.
DELETE FROM runtime_event_expectations
WHERE asset_id = @asset_id::text AND status = 'proposed' AND expires_at < @cutoff::timestamptz;

-- name: CountRuntimeEventExpectationsExcept :one
SELECT count(*) FROM runtime_event_expectations
WHERE asset_id = @asset_id::text AND NOT (source = @source::text AND rule = @rule::text);

-- name: UpsertRuntimeEventExpectation :one
-- A proposed mark never replaces a confirmed one that has not expired: the
-- conflict update is skipped and no row comes back. Every write takes a new revision.
INSERT INTO runtime_event_expectations (asset_id, source, rule, reason, set_by, author_kind, status, set_at, expires_at, confirmed_by, confirmed_at)
VALUES (@asset_id::text, @source::text, @rule::text, @reason::text, @set_by::text, @author_kind::text, @status::text, @now::timestamptz, @expires_at::timestamptz,
        @confirmed_by::text, sqlc.narg('confirmed_at')::timestamptz)
ON CONFLICT (asset_id, source, rule) DO UPDATE
SET reason = EXCLUDED.reason, set_by = EXCLUDED.set_by, author_kind = EXCLUDED.author_kind, status = EXCLUDED.status,
    set_at = EXCLUDED.set_at, expires_at = EXCLUDED.expires_at, confirmed_by = EXCLUDED.confirmed_by, confirmed_at = EXCLUDED.confirmed_at,
    revision = gen_random_uuid()
WHERE EXCLUDED.status = 'confirmed'
   OR runtime_event_expectations.status <> 'confirmed'
   OR runtime_event_expectations.expires_at <= @now::timestamptz
RETURNING *;

-- name: GetRuntimeEventExpectation :one
SELECT * FROM runtime_event_expectations
WHERE asset_id = $1 AND source = $2 AND rule = $3;

-- name: ListRuntimeEventExpectations :many
-- The marks on the named assets for the named rules; each key is source/rule
-- (a source never contains a slash).
SELECT * FROM runtime_event_expectations
WHERE asset_id = ANY(@asset_ids::text[])
  AND (source || '/' || rule) = ANY(@keys::text[])
ORDER BY asset_id, source, rule;

-- name: ConfirmRuntimeEventExpectation :one
UPDATE runtime_event_expectations
SET status = 'confirmed', confirmed_by = @confirmed_by::text, confirmed_at = @now::timestamptz, revision = gen_random_uuid()
WHERE asset_id = @asset_id::text AND source = @source::text AND rule = @rule::text
  AND revision = @revision::uuid
  AND status = 'proposed' AND expires_at > @now::timestamptz
RETURNING *;

-- name: DeleteRuntimeEventExpectation :one
DELETE FROM runtime_event_expectations
WHERE asset_id = @asset_id::text AND source = @source::text AND rule = @rule::text
  AND revision = @revision::uuid
RETURNING *;
