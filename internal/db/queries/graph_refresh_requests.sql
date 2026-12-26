-- name: BumpGraphRefreshRequest :one
-- Asks every graph engine to refresh now (a full sweep), and returns the new
-- request number.
INSERT INTO graph_refresh_requests (id, requested, requested_at)
VALUES (1, 1, now())
ON CONFLICT (id) DO UPDATE SET
    requested = graph_refresh_requests.requested + 1,
    requested_at = now()
RETURNING requested;

-- name: BumpGraphPartialRefreshRequest :exec
-- Asks every graph engine to refresh after a partial correlate; engines
-- debounce these.
INSERT INTO graph_refresh_requests (id, partial_requested, requested_at)
VALUES (1, 1, now())
ON CONFLICT (id) DO UPDATE SET
    partial_requested = graph_refresh_requests.partial_requested + 1,
    requested_at = now();

-- name: GetGraphRefreshRequest :one
-- The latest request numbers. pgx.ErrNoRows before the first request.
SELECT requested, partial_requested FROM graph_refresh_requests WHERE id = 1;

-- name: UpsertGraphEngineReplica :exec
-- Records what this engine replica's last successful sync covered. Coverage
-- never goes back: a beat that read it before a newer sync recorded more
-- cannot regress it.
INSERT INTO graph_engine_replicas (engine_id, covered, seen_at)
VALUES (@engine_id, @covered, now())
ON CONFLICT (engine_id) DO UPDATE SET
    covered = GREATEST(graph_engine_replicas.covered, EXCLUDED.covered),
    seen_at = now();

-- name: ListLiveGraphEngineReplicas :many
-- The replicas that polled within the window, and what each covers.
SELECT engine_id, covered FROM graph_engine_replicas
WHERE seen_at > now() - make_interval(secs => @window_seconds::double precision)
ORDER BY engine_id;

-- name: DeleteStaleGraphEngineReplicas :exec
-- Forgets replicas not seen for a day.
DELETE FROM graph_engine_replicas WHERE seen_at < now() - interval '1 day';

-- name: DeleteGraphEngineReplica :exec
-- Deregisters an engine replica on a clean shutdown.
DELETE FROM graph_engine_replicas WHERE engine_id = @engine_id;
