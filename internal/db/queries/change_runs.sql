-- name: RecordChangeRun :exec
-- A retried attempt of the same job is the same run: it starts over.
INSERT INTO change_runs (run_id, connector_id, origin, origin_ms, created_at)
VALUES (@run_id, @connector_id, @origin, @origin_ms, now())
ON CONFLICT (run_id) DO UPDATE SET
    connector_id = EXCLUDED.connector_id,
    origin = EXCLUDED.origin,
    origin_ms = EXCLUDED.origin_ms,
    created_at = EXCLUDED.created_at,
    synced_at = NULL,
    correlated_at = NULL,
    visible_at = NULL;

-- name: PurgeChangeRuns :exec
DELETE FROM change_runs WHERE created_at < now() - make_interval(secs => @max_age_seconds::float8);

-- name: MarkChangeRunSynced :exec
UPDATE change_runs SET synced_at = now() WHERE run_id = @run_id;

-- name: MarkChangeRunsCorrelated :many
-- Only the first partial correlate covering a run measures it.
UPDATE change_runs SET correlated_at = now()
WHERE run_id = ANY(@run_ids::bigint[]) AND correlated_at IS NULL
RETURNING run_id, connector_id, origin, origin_ms;

-- name: MarkChangeRunsVisible :many
-- A rebuild whose load-set marker read came after a run's writes landed
-- serves them. read_at is that read's database clock (load_set.sql
-- GetLoadSetState), the clock synced_at is stamped on: never a worker's.
UPDATE change_runs SET visible_at = now()
WHERE synced_at IS NOT NULL AND visible_at IS NULL AND synced_at < @read_at::timestamptz
RETURNING run_id, connector_id, origin, origin_ms;
