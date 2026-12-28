-- name: GetCTScanState :one
SELECT started_at, completed_at, known, reason, domains FROM intel_ct_scan_state WHERE singleton;

-- name: PutCTScanState :exec
INSERT INTO intel_ct_scan_state (singleton, started_at, completed_at, known, reason, domains)
VALUES (true, @started_at, sqlc.narg(completed_at), @known, @reason, @domains::text[])
ON CONFLICT (singleton) DO UPDATE SET started_at = excluded.started_at, completed_at = excluded.completed_at,
  known = excluded.known, reason = excluded.reason, domains = excluded.domains
WHERE intel_ct_scan_state.started_at <= excluded.started_at;
