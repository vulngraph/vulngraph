-- +goose Up
-- Agent identities (ADR 100): a workload an admin registered, identified by the
-- (issuer, audience, subject) its OIDC token carries. Presenting such a token
-- to POST /api/auth/agent-token yields a short-lived gpa_ access token whose
-- hash is stored in agent_tokens. Both tables cascade from their parent, so
-- deleting an identity, or its owner, ends every outstanding token at once.
CREATE TABLE agent_identities (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name            text        NOT NULL,
    issuer          text        NOT NULL,
    audience        text        NOT NULL,
    subject         text        NOT NULL,
    scope           text        NOT NULL CHECK (scope IN ('read', 'write', 'admin')),
    max_ttl_seconds integer     NOT NULL CHECK (max_ttl_seconds BETWEEN 60 AND 3600),
    enabled         boolean     NOT NULL DEFAULT true,
    -- Bumped on every disable. An exchange captures it when it picks the
    -- identity and issues its token only if it is unchanged under the row lock,
    -- so a disable and re-enable during an exchange still refuses it.
    revocation_generation bigint NOT NULL DEFAULT 0,
    owner_user_id   uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_identities_claims_key UNIQUE (issuer, audience, subject)
);

CREATE INDEX agent_identities_owner_idx ON agent_identities (owner_user_id);

-- token_hash is the hex SHA-256 of the gpa_ token (256 random bits, so an
-- unsalted digest cannot be brute-forced); the token itself is never stored.
CREATE TABLE agent_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id uuid        NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE,
    token_hash  text        NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

CREATE INDEX agent_tokens_identity_idx ON agent_tokens (identity_id, expires_at);

-- +goose Down
DROP TABLE agent_tokens;
DROP TABLE agent_identities;
