-- name: LockOAuthClients :exec
-- Serialises registrations, so concurrent ones cannot all see room under the
-- cap.
SELECT pg_advisory_xact_lock(hashtext('oauth_clients'));

-- name: InsertOAuthClient :one
-- Inserts a client while fewer than max are registered; no row past the cap.
-- Run after LockOAuthClients in the same transaction.
INSERT INTO oauth_clients (id, name, redirect_uris)
SELECT @id::text, @name::text, @redirect_uris::text[]
WHERE (SELECT count(*) FROM oauth_clients) < @max_clients::bigint
RETURNING *;

-- name: DeleteUnusedOAuthClients :execrows
-- Clients that hold no grant and either never got one and registered before
-- unused_cutoff (an abandoned or junk registration: a pending consent, which
-- anyone can open, does not keep it), or were last granted before
-- granted_cutoff, past the longest any grant of theirs could have lived.
-- DeleteDeadOAuthGrants runs first.
DELETE FROM oauth_clients c
WHERE NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.id)
  AND ((c.last_granted_at IS NULL AND c.created_at < @unused_cutoff::timestamptz)
       OR c.last_granted_at < @granted_cutoff::timestamptz);

-- name: MarkOAuthClientGranted :one
-- Stamps a client as granted, in the transaction that stores the grant. The
-- row lock it takes makes a concurrent DeleteUnusedOAuthClients wait and
-- then re-check the row, which no longer matches; no row when the client was
-- already deleted.
UPDATE oauth_clients SET last_granted_at = now() WHERE id = @id::text RETURNING id;

-- name: ListOAuthClients :many
-- Every registered client with its live grants (unrevoked, within the
-- maximum age, holding an unspent unexpired code or token) and unexpired
-- consents, newest first.
SELECT c.id, c.name, c.redirect_uris, c.created_at,
       (SELECT count(*) FROM oauth_grants g
        WHERE g.client_id = c.id AND g.revoked_at IS NULL AND g.created_at > @grant_not_before::timestamptz
          AND EXISTS (SELECT 1 FROM oauth_secrets s
                      WHERE s.grant_id = g.id AND s.used_at IS NULL AND s.expires_at > @now::timestamptz))::bigint AS live_grants,
       (SELECT count(*) FROM oauth_auth_requests r WHERE r.client_id = c.id AND r.expires_at > @now::timestamptz)::bigint AS pending_requests
FROM oauth_clients c
ORDER BY c.created_at DESC
LIMIT 1000;

-- name: DeleteOAuthClient :one
-- Removes a client with its consents, grants and every code and token under
-- them (ON DELETE CASCADE).
DELETE FROM oauth_clients WHERE id = $1 RETURNING *;

-- name: GetOAuthClient :one
SELECT * FROM oauth_clients WHERE id = $1;

-- name: LockOAuthClientRequests :exec
-- Serialises one client's consents, so concurrent ones cannot all see room
-- under the pending cap.
SELECT pg_advisory_xact_lock(hashtext('oauth_auth_requests:' || @client_id::text));

-- name: InsertOAuthAuthRequest :one
-- Holds a consent while the client has fewer than max_pending unexpired ones;
-- no row past the cap. Run after LockOAuthClientRequests in the same
-- transaction.
INSERT INTO oauth_auth_requests (client_id, redirect_uri, state, code_challenge, scope, resource, expires_at)
SELECT @client_id::text, @redirect_uri::text, @state::text, @code_challenge::text, @scope::text, @resource::text, @expires_at::timestamptz
WHERE (SELECT count(*) FROM oauth_auth_requests p
       WHERE p.client_id = @client_id::text AND p.expires_at > @now::timestamptz) < @max_pending::bigint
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
-- it with its grant; no row when it is unknown, expired, already spent, its
-- grant was revoked or made before grant_not_before (the grant's maximum
-- age), or its owner is disabled.
UPDATE oauth_secrets s SET used_at = @now::timestamptz
FROM oauth_grants g, users u
WHERE s.secret_hash = @secret_hash::text AND s.kind = @kind::text
  AND s.used_at IS NULL AND s.expires_at > @now::timestamptz
  AND g.id = s.grant_id AND g.revoked_at IS NULL AND g.created_at > @grant_not_before::timestamptz
  AND u.id = g.user_id AND u.disabled_at IS NULL
RETURNING s.grant_id, s.redirect_uri, s.code_challenge, g.client_id, g.resource, g.scope;

-- name: SpentOAuthSecretGrant :one
-- The grant of a code or refresh token that was already spent: presenting it
-- again is a replay.
SELECT grant_id FROM oauth_secrets
WHERE secret_hash = @secret_hash::text AND kind = @kind::text AND used_at IS NOT NULL;

-- name: VerifyOAuthAccessToken :one
-- An access token authenticates while it is unexpired, its grant is not
-- revoked or past its maximum age, and its owner is not disabled.
SELECT sqlc.embed(g), s.expires_at AS token_expires_at,
       u.email AS owner_email, u.role AS owner_role, u.created_at AS owner_created_at,
       u.admin_since AS owner_admin_since, u.authority_version AS owner_authority_version
FROM oauth_secrets s
JOIN oauth_grants g ON g.id = s.grant_id
JOIN users u ON u.id = g.user_id
WHERE s.secret_hash = @secret_hash::text AND s.kind = 'access'
  AND s.expires_at > @now::timestamptz
  AND g.revoked_at IS NULL AND g.created_at > @grant_not_before::timestamptz AND u.disabled_at IS NULL;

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
-- Live grants with their client, newest first: one user's, or everyone's. A
-- live grant is unrevoked, within its maximum age and holds an unspent,
-- unexpired code or token.
SELECT sqlc.embed(g), c.name AS client_name, c.redirect_uris
FROM oauth_grants g JOIN oauth_clients c ON c.id = g.client_id
WHERE g.revoked_at IS NULL AND g.created_at > @grant_not_before::timestamptz
  AND EXISTS (SELECT 1 FROM oauth_secrets s
              WHERE s.grant_id = g.id AND s.used_at IS NULL AND s.expires_at > @now::timestamptz)
  AND (@any_user::boolean OR g.user_id = @user_id::uuid)
ORDER BY g.created_at DESC
LIMIT 500;

-- name: DeleteDeadOAuthGrants :execrows
-- Grants that can no longer authenticate: revoked, past their maximum age,
-- or holding no unspent, unexpired code or token. A secret spent within the
-- last minute counts as live, so a grant between spending its refresh token
-- and storing the next one is not swept.
DELETE FROM oauth_grants g
WHERE g.revoked_at IS NOT NULL
   OR g.created_at <= @grant_not_before::timestamptz
   OR NOT EXISTS (
        SELECT 1 FROM oauth_secrets s
        WHERE s.grant_id = g.id
          AND ((s.used_at IS NULL AND s.expires_at > @now::timestamptz) OR s.used_at > @spent_after::timestamptz));

-- name: DeleteExpiredOAuthSecrets :execrows
DELETE FROM oauth_secrets WHERE expires_at <= @now::timestamptz;
