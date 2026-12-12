-- +goose Up
-- Limits that narrow a machine credential below its scope (auth.CredentialLimits):
-- the MCP tools it may call and the cloud accounts it may read. NULL leaves
-- that axis unlimited. An empty array is refused here as well as in the
-- service, so it can never be read as "nothing" by one reader and "all" by
-- another.
ALTER TABLE api_keys
    ADD COLUMN allowed_tools    text[] CHECK (allowed_tools IS NULL OR cardinality(allowed_tools) BETWEEN 1 AND 100),
    ADD COLUMN allowed_accounts text[] CHECK (allowed_accounts IS NULL OR cardinality(allowed_accounts) BETWEEN 1 AND 100);

ALTER TABLE agent_identities
    ADD COLUMN allowed_tools    text[] CHECK (allowed_tools IS NULL OR cardinality(allowed_tools) BETWEEN 1 AND 100),
    ADD COLUMN allowed_accounts text[] CHECK (allowed_accounts IS NULL OR cardinality(allowed_accounts) BETWEEN 1 AND 100);

-- +goose Down
ALTER TABLE agent_identities DROP COLUMN allowed_accounts, DROP COLUMN allowed_tools;
ALTER TABLE api_keys DROP COLUMN allowed_accounts, DROP COLUMN allowed_tools;
