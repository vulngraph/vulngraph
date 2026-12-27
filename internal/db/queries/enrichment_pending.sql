-- name: LockEnrichmentShard :one
SELECT rows_pending, bytes_pending FROM enrichment_pending_shards WHERE shard = @shard FOR UPDATE;

-- name: GetPendingEnrichmentInputs :many
SELECT finding_id, source, change_origin_ms, change_run_id, change_origin, change_connector_id
FROM enrichment_pending WHERE finding_id = ANY(@ids::text[]);

-- name: UpsertPendingEnrichmentBatch :exec
-- first_admitted_at is set on admission and deliberately absent from the
-- conflict update: a re-admission bumps revision but keeps the earliest
-- admission, so the pending age never resets while the work still waits.
-- The change columns are written as given: Enqueue has already merged them
-- with the pending row's under the shard lock (enrichwork.preferChange).
INSERT INTO enrichment_pending (finding_id, source, shard, priority, change_origin_ms, change_run_id, change_origin, change_connector_id, first_admitted_at)
SELECT unnest(@ids::text[]), unnest(@sources::text[]), unnest(@shards::smallint[]), @priority,
       unnest(@change_origins::bigint[]), unnest(@change_runs::bigint[]), unnest(@change_kinds::text[]), unnest(@change_connectors::text[]), now()
ON CONFLICT (finding_id) DO UPDATE SET
    source = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE enrichment_pending.source END,
    priority = least(enrichment_pending.priority, EXCLUDED.priority),
    change_origin_ms = EXCLUDED.change_origin_ms,
    change_run_id = EXCLUDED.change_run_id,
    change_origin = EXCLUDED.change_origin,
    change_connector_id = EXCLUDED.change_connector_id,
    revision = nextval('enrichment_pending_revision');

-- name: AdjustEnrichmentShard :exec
UPDATE enrichment_pending_shards
SET rows_pending = rows_pending + @rows_delta, bytes_pending = bytes_pending + @bytes_delta
WHERE shard = @shard;

-- name: PendingEnrichmentPage :many
-- One batch lane's page: the rows of the shard whose priority falls in that
-- lane's range (enrichwork.Lane).
SELECT finding_id, source, revision, change_origin_ms, change_run_id, change_origin, change_connector_id FROM enrichment_pending
WHERE shard = @shard AND priority BETWEEN @min_priority AND @max_priority
ORDER BY priority, revision LIMIT @page_limit;

-- name: AckPendingEnrichment :many
DELETE FROM enrichment_pending AS p
USING (SELECT unnest(@ids::text[]) AS id, unnest(@revisions::bigint[]) AS revision) AS done
WHERE p.shard = @shard AND p.finding_id = done.id AND p.revision = done.revision
RETURNING p.finding_id, p.source;

-- name: PendingEnrichmentShards :many
SELECT shard FROM enrichment_pending_shards WHERE rows_pending > 0 ORDER BY shard;

-- name: GetEnrichmentScan :one
SELECT cursor_value, revision FROM enrichment_scan_progress WHERE mode = @mode;

-- name: LockEnrichmentScan :one
SELECT revision FROM enrichment_scan_progress WHERE mode = @mode FOR UPDATE;

-- name: SaveEnrichmentScan :exec
UPDATE enrichment_scan_progress SET cursor_value = @cursor_value, revision = revision + 1
WHERE mode = @mode;

-- name: PendingEnrichmentLanePriority :one
-- The most urgent priority one batch lane still has pending in the shard, or 0
-- when that lane has nothing pending there.
SELECT coalesce(min(priority), 0)::smallint FROM enrichment_pending
WHERE shard = sqlc.arg(shard)::smallint
  AND priority BETWEEN sqlc.arg(min_priority)::smallint AND sqlc.arg(max_priority)::smallint;

-- name: LockEnrichmentShards :many
SELECT shard, rows_pending, bytes_pending FROM enrichment_pending_shards
WHERE shard = ANY(@shards::smallint[]) ORDER BY shard FOR UPDATE;

-- name: AdjustEnrichmentShards :exec
UPDATE enrichment_pending_shards AS s
SET rows_pending = s.rows_pending + delta.rows_delta,
    bytes_pending = s.bytes_pending + delta.bytes_delta
FROM (SELECT unnest(@shards::smallint[]) AS shard,
             unnest(@rows_deltas::integer[]) AS rows_delta,
             unnest(@bytes_deltas::integer[]) AS bytes_delta) AS delta
WHERE s.shard = delta.shard;

-- name: PendingEnrichmentDepth :one
SELECT coalesce(sum(rows_pending), 0)::bigint FROM enrichment_pending_shards;

-- name: PendingEnrichmentBacklog :many
-- One row per shard and batch lane holding pending work (rescore: admitted at
-- the re-score wave's priorities): its row count, its oldest admission and
-- the database's clock, so the age is measured on one clock. The table is
-- bounded (64 shards x 512 rows), so the scan is small.
SELECT shard, (priority >= sqlc.arg(rescore_priority)::smallint)::boolean AS rescore,
       count(*)::bigint AS pending_rows,
       min(first_admitted_at)::timestamptz AS oldest_admitted_at,
       now()::timestamptz AS read_at
FROM enrichment_pending GROUP BY shard, rescore ORDER BY shard, rescore;

-- name: PendingEnrichmentFreshBacklog :one
-- The change-driven part of the backlog: rows at the default priority (fresh
-- changes and backfill, which routine work never outranks), the oldest one's
-- first admission and the database's clock, so the age is measured on one
-- clock. With no such rows the oldest admission is the read time.
SELECT count(*)::bigint AS pending_rows,
       coalesce(min(first_admitted_at), now())::timestamptz AS oldest_admitted_at,
       now()::timestamptz AS read_at
FROM enrichment_pending WHERE priority <= 1;
