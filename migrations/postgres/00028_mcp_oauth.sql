-- +goose Up
-- OAuth 2.1 for MCP clients (ADR 106). Vulngraph is the authorization server
-- for its own MCP endpoint: a client registers itself (RFC 7591, public
-- clients only), a signed-in person approves it on the consent page, and the
-- client exchanges the code (PKCE S256) for an access token that works only
-- on POST /api/mcp. Every secret is stored as its SHA-256; none is stored in
-- the clear.
CREATE TABLE oauth_clients (
    id            text        PRIMARY KEY,
    name          text        NOT NULL,
    redirect_uris text[]      NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 10),
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- A pending consent: what the client asked for, held until a person approves
-- or denies it, or it expires.
CREATE TABLE oauth_auth_requests (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id      text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    redirect_uri   text        NOT NULL,
    state          text        NOT NULL,
    code_challenge text        NOT NULL,
    scope          text        NOT NULL CHECK (scope IN ('read', 'write', 'admin')),
    resource       text        NOT NULL,
    expires_at     timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- What a person approved for one client: the role (capped at the person's
-- current role whenever it is used) and the limits. Revoking it ends every
-- code and token issued under it.
CREATE TABLE oauth_grants (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id        text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id          uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope            text        NOT NULL CHECK (scope IN ('read', 'write', 'admin')),
    allowed_tools    text[]      CHECK (allowed_tools IS NULL OR cardinality(allowed_tools) BETWEEN 1 AND 100),
    allowed_accounts text[]      CHECK (allowed_accounts IS NULL OR cardinality(allowed_accounts) BETWEEN 1 AND 100),
    resource         text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_used_at     timestamptz,
    revoked_at       timestamptz
);

CREATE INDEX oauth_grants_user_idx ON oauth_grants (user_id, created_at DESC);

-- Authorization codes, access tokens and refresh tokens, by digest. A code
-- and a refresh token are spent once (used_at); presenting a spent one again
-- revokes the grant.
CREATE TABLE oauth_secrets (
    secret_hash    text        PRIMARY KEY,
    grant_id       uuid        NOT NULL REFERENCES oauth_grants (id) ON DELETE CASCADE,
    kind           text        NOT NULL CHECK (kind IN ('code', 'access', 'refresh')),
    redirect_uri   text        NOT NULL DEFAULT '',
    code_challenge text        NOT NULL DEFAULT '',
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX oauth_secrets_grant_idx ON oauth_secrets (grant_id, kind);
CREATE INDEX oauth_secrets_expiry_idx ON oauth_secrets (expires_at);

-- +goose Down
DROP TABLE oauth_secrets;
DROP TABLE oauth_grants;
DROP TABLE oauth_auth_requests;
DROP TABLE oauth_clients;
