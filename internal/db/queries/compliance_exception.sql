-- name: UpsertComplianceException :one
INSERT INTO compliance_exceptions (control_id, resource_id, reason, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (control_id, resource_id) DO UPDATE
  SET reason = EXCLUDED.reason, created_by = EXCLUDED.created_by,
      created_at = now(), expires_at = EXCLUDED.expires_at
RETURNING *;

-- name: DeleteComplianceException :execrows
DELETE FROM compliance_exceptions WHERE control_id = $1 AND resource_id = $2;

-- name: ListComplianceExceptions :many
SELECT * FROM compliance_exceptions ORDER BY control_id, resource_id;
