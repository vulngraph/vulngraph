-- name: GetKEVRefreshStatusG1 :one
SELECT started_at, last_success_at, known FROM kev_refresh_state WHERE singleton;

-- name: BeginKEVRefreshG1 :exec
INSERT INTO kev_refresh_state (singleton, started_at, known) VALUES (true, @started_at, false)
ON CONFLICT (singleton) DO UPDATE SET started_at = excluded.started_at, known = false
WHERE kev_refresh_state.started_at <= excluded.started_at;

-- name: FinishKEVRefreshG1 :exec
UPDATE kev_refresh_state SET known = @known, last_success_at = CASE WHEN @known THEN @finished_at::timestamptz ELSE last_success_at END
WHERE singleton AND started_at = @started_at;
