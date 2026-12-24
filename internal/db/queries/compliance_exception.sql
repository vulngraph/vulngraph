-- name: UpsertComplianceException :one
INSERT INTO compliance_exceptions (control_id, check_id, resource_id, reason, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (control_id, check_id, resource_id) DO UPDATE
  SET reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at
RETURNING *;

-- name: GetComplianceException :one
SELECT * FROM compliance_exceptions WHERE control_id = $1 AND check_id = $2 AND resource_id = $3;

-- name: DeleteComplianceException :execrows
DELETE FROM compliance_exceptions WHERE control_id = $1 AND check_id = $2 AND resource_id = $3;

-- name: ListComplianceExceptions :many
SELECT * FROM compliance_exceptions ORDER BY control_id, check_id, resource_id;
