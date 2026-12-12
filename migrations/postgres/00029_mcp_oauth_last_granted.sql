-- +goose Up
-- A client that ever got a grant is kept until last_granted_at plus the
-- longest a grant and its last refresh token can live (ADR 106), so an MCP
-- client that keeps its client_id can be approved again after its grant
-- ends; one that never got a grant is still swept a day after it registered.
ALTER TABLE oauth_clients ADD COLUMN last_granted_at timestamptz;

UPDATE oauth_clients c
SET last_granted_at = (SELECT max(g.created_at) FROM oauth_grants g WHERE g.client_id = c.id);

-- The sweep, the pending cap and the registry listing look rows up by client.
CREATE INDEX oauth_auth_requests_client_idx ON oauth_auth_requests (client_id, expires_at);
CREATE INDEX oauth_grants_client_idx ON oauth_grants (client_id);

-- +goose Down
DROP INDEX oauth_grants_client_idx;
DROP INDEX oauth_auth_requests_client_idx;
ALTER TABLE oauth_clients DROP COLUMN last_granted_at;
