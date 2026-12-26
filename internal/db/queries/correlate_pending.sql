-- name: UpsertCorrelatePending :exec
-- The ids arrive sorted and distinct, so concurrent writers lock rows in one
-- order. A re-invalidation keeps first_seen_at and moves last_seen_at.
INSERT INTO correlate_pending (asset_id, first_seen_at, last_seen_at)
SELECT id, now(), now() FROM unnest(@ids::text[]) AS id ORDER BY id
ON CONFLICT (asset_id) DO UPDATE SET last_seen_at = now();

-- name: TryLockCorrelatePending :one
-- One coalescer drains at a time across every process; the lock is released
-- with the transaction.
SELECT pg_try_advisory_xact_lock(hashtextextended('correlate_pending:drain', 0))::boolean AS locked;

-- name: CorrelatePendingStats :one
-- bytes is the JSON-escaped argument charge correlateIDBytes computes in Go.
SELECT count(*)::bigint AS pending,
       coalesce(sum(6 * octet_length(asset_id) + 3), 0)::bigint AS bytes,
       coalesce(min(first_seen_at), now())::timestamptz AS oldest,
       coalesce(max(last_seen_at), now())::timestamptz AS last_seen,
       now()::timestamptz AS read_at
FROM correlate_pending;

-- name: ClaimCorrelatePending :many
-- SKIP LOCKED leaves a row a writer is re-invalidating for the next flush, so
-- the claim never waits on a sync.
DELETE FROM correlate_pending
WHERE asset_id IN (
    SELECT asset_id FROM correlate_pending ORDER BY asset_id LIMIT @claim_limit FOR UPDATE SKIP LOCKED
)
RETURNING asset_id;
