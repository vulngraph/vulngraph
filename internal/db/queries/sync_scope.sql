-- name: GetConnectorScopeRun :one
-- The connector's run in flight, if any (at most one, by index).
SELECT run_id, connector_id, started_at, deadline, fan_out
FROM sync_scope_runs WHERE connector_id = $1;

-- name: GetScopeRun :one
SELECT run_id, connector_id, started_at, deadline, fan_out
FROM sync_scope_runs WHERE run_id = $1;

-- name: LockScopeRun :one
-- Serializes the units of one run as they finish, so the last of them sees
-- every other one's outcome and wakes the coordinator.
SELECT run_id, connector_id, started_at, deadline, fan_out
FROM sync_scope_runs WHERE run_id = $1 FOR UPDATE;

-- name: CreateScopeRun :exec
INSERT INTO sync_scope_runs (run_id, connector_id, started_at, deadline, fan_out)
VALUES ($1, $2, $3, $4, $5);

-- name: CreateScopeUnit :exec
INSERT INTO sync_scope_units (run_id, position, scopes) VALUES ($1, $2, $3);

-- name: QueueScopeUnits :many
-- Takes up to @n of the run's pending units, in order, for jobs inserted in
-- the same transaction. The pick is a CTE, which a locking query evaluates
-- once: as an IN subquery the planner may re-run it per row and take more
-- than @n.
WITH picked AS (
    SELECT p.position FROM sync_scope_units p
    WHERE p.run_id = sqlc.arg('run_id') AND p.state = 'pending'
    ORDER BY p.position LIMIT sqlc.arg('n') FOR UPDATE SKIP LOCKED
)
UPDATE sync_scope_units u SET state = 'queued'
FROM picked
WHERE u.run_id = sqlc.arg('run_id') AND u.position = picked.position
RETURNING u.position, u.scopes;

-- name: SetScopeUnitJob :exec
UPDATE sync_scope_units SET job_id = $3 WHERE run_id = $1 AND position = $2;

-- name: LeaseScopeUnit :one
-- A job takes its unit: one still to report whose lease, if any, has run
-- out. A unit another live job holds, or one that already reported, returns
-- no row.
UPDATE sync_scope_units
SET state = 'running', lease_token = sqlc.arg('token'), lease_until = sqlc.arg('until')
WHERE run_id = sqlc.arg('run_id') AND position = sqlc.arg('position')
  AND state IN ('queued', 'running')
  AND (lease_until IS NULL OR lease_until < sqlc.arg('now'))
RETURNING scopes;

-- name: ReleaseScopeUnit :exec
-- A job that will retry gives its lease back, so the retry can take it, and
-- records why its attempt failed (@error, kept when empty), so a unit still
-- waiting on its retry when the run's budget ends is read as failed.
UPDATE sync_scope_units
SET lease_until = NULL,
    error = CASE WHEN sqlc.arg('error')::text = '' THEN error ELSE sqlc.arg('error')::text END
WHERE run_id = sqlc.arg('run_id') AND position = sqlc.arg('position')
  AND lease_token = sqlc.arg('token') AND state = 'running';

-- name: FinishScopeUnit :execrows
-- Records a unit's outcome, only for the job that still holds its lease: a
-- job whose lease ran out and was taken over records nothing.
UPDATE sync_scope_units
SET state = sqlc.arg('state'), part = sqlc.arg('part'), error = sqlc.arg('error'),
    finished_at = sqlc.arg('finished_at'), lease_until = NULL
WHERE run_id = sqlc.arg('run_id') AND position = sqlc.arg('position')
  AND lease_token = sqlc.arg('token') AND state = 'running';

-- name: FailScopeUnit :execrows
-- The coordinator fails a unit whose job ended without reporting.
UPDATE sync_scope_units
SET state = 'failed', error = sqlc.arg('error'), finished_at = sqlc.arg('finished_at'), lease_until = NULL
WHERE run_id = sqlc.arg('run_id') AND position = sqlc.arg('position') AND state IN ('queued', 'running');

-- name: ListScopeUnits :many
SELECT position, scopes, state, job_id, lease_until, error
FROM sync_scope_units WHERE run_id = $1 ORDER BY position;

-- name: ListScopeParts :many
SELECT position, part FROM sync_scope_units
WHERE run_id = $1 AND state = 'done' AND part IS NOT NULL ORDER BY position;

-- name: DeleteScopeRun :exec
DELETE FROM sync_scope_runs WHERE run_id = $1;

-- name: LockRateBudget :one
-- The bucket for @key, created full (@tokens) on first use, locked for the
-- transaction that spends it.
INSERT INTO api_rate_budgets (key, tokens, refilled_at) VALUES (sqlc.arg('key'), sqlc.arg('tokens'), sqlc.arg('now'))
ON CONFLICT (key) DO UPDATE SET key = EXCLUDED.key
RETURNING tokens, refilled_at, paused_until;

-- name: SetRateBudget :exec
UPDATE api_rate_budgets SET tokens = $2, refilled_at = $3, paused_until = $4 WHERE key = $1;
