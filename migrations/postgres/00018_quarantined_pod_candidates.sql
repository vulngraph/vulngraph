-- +goose Up
CREATE INDEX asset_deletions_quarantine_owner_idx ON asset_deletions (connector_id, asset_id)
WHERE kubernetes_scope_unverified AND retired_at IS NULL;

-- +goose Down
DROP INDEX asset_deletions_quarantine_owner_idx;
