-- +goose Up
-- The operator's environment declaration for a connector (prod, staging or
-- dev; '' declares none) and per-account entries ({"<account id>": "prod"}),
-- which win over the default for that account. The sync stamps the matching
-- value on every asset it collects; a resource's own environment tag or
-- Kubernetes namespace still wins over a declaration.
ALTER TABLE connectors
    ADD COLUMN environment text NOT NULL DEFAULT '',
    ADD COLUMN account_environments jsonb NOT NULL DEFAULT '{}'::jsonb;

-- +goose Down
ALTER TABLE connectors
    DROP COLUMN account_environments,
    DROP COLUMN environment;
