-- name: InsertOAuthClient :one
-- Inserts a client while fewer than max are registered; no row past the cap.
INSERT INTO oauth_clients (id, name, redirect_uris)
SELECT @id::text, @name::text, @redirect_uris::text[]
WHERE (SELECT count(*) FROM oauth_clients) < @max_clients::bigint
RETURNING *;

-- name: CountPendingOAuthAuthRequests :one
SELECT count(*) FROM oauth_auth_requests WHERE client_id = $1 AND expires_at > @now::timestamptz;

-- name: DeleteUnusedOAuthClients :execrows
-- Clients that registered before the cutoff and never got a grant: what an
-- abandoned or junk registration leaves behind.
DELETE FROM oauth_clients c
WHERE c.created_at < @cutoff::timestamptz
  AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM oauth_auth_requests r WHERE r.client_id = c.id);

-- name: GetOAuthClient :one
SELECT * FROM oauth_clients WHERE id = $1;

-- name: InsertOAuthAuthRequest :one
INSERT INTO oauth_auth_requests (client_id, redirect_uri, state, code_challenge, scope, resource, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, @expires_at::timestamptz)
RETURNING *;

-- name: GetOAuthAuthRequest :one
-- A pending request with its client, while unexpired.
SELECT r.*, c.name AS client_name
FROM oauth_auth_requests r JOIN oauth_clients c ON c.id = r.client_id
WHERE r.id = @id::uuid AND r.expires_at > @now::timestamptz;

-- name: TakeOAuthAuthRequest :one
-- Removes and returns a pending request, so it is decided once.
DELETE FROM oauth_auth_requests WHERE id = @id::uuid AND expires_at > @now::timestamptz RETURNING *;

-- name: DeleteExpiredOAuthAuthRequests :execrows
DELETE FROM oauth_auth_requests WHERE expires_at <= @now::timestamptz;

-- name: InsertOAuthGrant :one
INSERT INTO oauth_grants (client_id, user_id, scope, allowed_tools, allowed_accounts, resource)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: InsertOAuthSecret :exec
INSERT INTO oauth_secrets (secret_hash, grant_id, kind, redirect_uri, code_challenge, expires_at)
VALUES ($1, $2, $3, $4, $5, @expires_at::timestamptz);

-- name: SpendOAuthSecret :one
-- Marks an unexpired code or refresh token of a live grant used and returns
-- it with its grant; no row when it is unknown, expired, already spent or its
-- grant was revoked.
UPDATE oauth_secrets s SET used_at = @now::timestamptz
FROM oauth_grants g
WHERE s.secret_hash = @secret_hash::text AND s.kind = @kind::text
  AND s.used_at IS NULL AND s.expires_at > @now::timestamptz
  AND g.id = s.grant_id AND g.revoked_at IS NULL
RETURNING s.grant_id, s.redirect_uri, s.code_challenge, g.client_id, g.resource, g.scope;

-- name: SpentOAuthSecretGrant :one
-- The grant of a code or refresh token that was already spent: presenting it
-- again is a replay.
SELECT grant_id FROM oauth_secrets
WHERE secret_hash = @secret_hash::text AND kind = @kind::text AND used_at IS NOT NULL;

-- name: VerifyOAuthAccessToken :one
-- An access token authenticates while it is unexpired, its grant is not
-- revoked and its owner is not disabled.
SELECT sqlc.embed(g), s.expires_at AS token_expires_at,
       u.email AS owner_email, u.role AS owner_role, u.created_at AS owner_created_at,
       u.admin_since AS owner_admin_since, u.authority_version AS owner_authority_version
FROM oauth_secrets s
JOIN oauth_grants g ON g.id = s.grant_id
JOIN users u ON u.id = g.user_id
WHERE s.secret_hash = @secret_hash::text AND s.kind = 'access'
  AND s.expires_at > @now::timestamptz
  AND g.revoked_at IS NULL AND u.disabled_at IS NULL;

-- name: TouchOAuthGrant :exec
UPDATE oauth_grants SET last_used_at = @now::timestamptz
WHERE id = @id::uuid AND (last_used_at IS NULL OR last_used_at < @stale_before::timestamptz);

-- name: RevokeOAuthGrant :one
-- Revokes a live grant (of one user, unless any_user) and returns it.
UPDATE oauth_grants SET revoked_at = @now::timestamptz
WHERE id = @id::uuid AND revoked_at IS NULL AND (@any_user::boolean OR user_id = @user_id::uuid)
RETURNING *;

-- name: DeleteOAuthSecretsForGrant :execrows
DELETE FROM oauth_secrets WHERE grant_id = @grant_id::uuid;

-- name: ListOAuthGrants :many
-- Live grants with their client, newest first: one user's, or everyone's.
SELECT sqlc.embed(g), c.name AS client_name, c.redirect_uris
FROM oauth_grants g JOIN oauth_clients c ON c.id = g.client_id
WHERE g.revoked_at IS NULL AND (@any_user::boolean OR g.user_id = @user_id::uuid)
ORDER BY g.created_at DESC
LIMIT 500;

-- name: DeleteExpiredOAuthSecrets :execrows
DELETE FROM oauth_secrets WHERE expires_at <= @now::timestamptz;
