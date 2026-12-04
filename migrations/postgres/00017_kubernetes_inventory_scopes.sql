-- +goose Up
-- Inventory in ClickHouse survives connector deletion. Keep the scope and the
-- last verified physical identity so a replacement can safely reattach.
CREATE TABLE kubernetes_inventory_scopes (
    scope text PRIMARY KEY,
    connector_id uuid UNIQUE REFERENCES connectors(id) ON DELETE SET NULL,
    kube_system_uid text NOT NULL DEFAULT '',
    -- An old connector may have written inventory before UIDs were required.
    legacy_unverified boolean NOT NULL
);

-- A pre-upgrade pod absence carries no verified cluster identity. Preserve
-- its evidence and time, but the independent retirement worker must not act on it.
ALTER TABLE asset_deletions ADD COLUMN kubernetes_scope_unverified boolean NOT NULL DEFAULT false;
UPDATE asset_deletions d SET kubernetes_scope_unverified = true
FROM connectors c WHERE d.connector_id = c.id::text AND c.type = 'kubernetes' AND d.retired_at IS NULL;

-- +goose Down
ALTER TABLE asset_deletions DROP COLUMN kubernetes_scope_unverified;
DROP TABLE kubernetes_inventory_scopes;
