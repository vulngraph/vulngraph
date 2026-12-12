-- name: InsertAgentIdentity :one
INSERT INTO agent_identities (name, issuer, audience, subject, scope, max_ttl_seconds, owner_user_id, allowed_tools, allowed_accounts)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: ListAgentIdentities :many
SELECT * FROM agent_identities ORDER BY created_at DESC, id;

-- name: SetAgentIdentityEnabled :one
UPDATE agent_identities
SET enabled = @enabled::boolean,
    updated_at = now(),
    revocation_generation = revocation_generation + CASE WHEN @enabled::boolean THEN 0 ELSE 1 END
WHERE id = @id::uuid
RETURNING *;

-- name: DeleteAgentTokensForIdentity :execrows
DELETE FROM agent_tokens WHERE identity_id = $1;

-- name: DeleteAgentIdentity :one
DELETE FROM agent_identities WHERE id = $1 RETURNING *;

-- name: ListAgentIdentityCandidates :many
-- Enabled identities of one issuer whose owner is not disabled: the only ones
-- an exchange may match.
SELECT i.* FROM agent_identities i
JOIN users u ON u.id = i.owner_user_id
WHERE i.issuer = $1 AND i.enabled AND u.disabled_at IS NULL
ORDER BY i.created_at, i.id;

-- name: LockAgentIdentityForIssue :one
-- Takes the identity's row lock for the rest of the transaction and returns it
-- only if it is still enabled, its owner is not disabled and nothing disabled
-- it since the exchange chose it. Issuing, counting and disabling all take this
-- lock, so they run one at a time.
SELECT i.id FROM agent_identities i
JOIN users u ON u.id = i.owner_user_id
WHERE i.id = @id::uuid AND i.enabled AND i.revocation_generation = @generation::bigint AND u.disabled_at IS NULL
FOR UPDATE OF i;

-- name: DeleteExpiredAgentTokens :execrows
DELETE FROM agent_tokens WHERE identity_id = $1 AND expires_at <= $2;

-- name: InsertAgentTokenIfRoom :one
INSERT INTO agent_tokens (identity_id, token_hash, expires_at)
SELECT @identity_id::uuid, @token_hash::text, @expires_at::timestamptz
WHERE (SELECT count(*) FROM agent_tokens WHERE identity_id = @identity_id::uuid AND expires_at > @now::timestamptz) < @max_active::bigint
RETURNING id;

-- name: VerifyAgentToken :one
-- A token authenticates only while it is unexpired, its identity is enabled
-- and its owner is not disabled.
SELECT t.id AS token_id, t.expires_at AS token_expires_at,
       sqlc.embed(i),
       u.email AS owner_email, u.role AS owner_role, u.created_at AS owner_created_at,
       u.admin_since AS owner_admin_since, u.authority_version AS owner_authority_version
FROM agent_tokens t
JOIN agent_identities i ON i.id = t.identity_id
JOIN users u ON u.id = i.owner_user_id
WHERE t.token_hash = @token_hash::text
  AND t.expires_at > @now::timestamptz
  AND i.enabled
  AND u.disabled_at IS NULL;
