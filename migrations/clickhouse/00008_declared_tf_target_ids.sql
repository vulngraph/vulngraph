-- +goose Up
-- The Terraform state ingest stored the state `id` of every declared resource
-- as target_id. For types such as random_string and random_id that id is the
-- generated value itself. The ingest now keeps the id only for types whose id
-- is a cloud identifier and drops the others, so their old rows would linger
-- until the TTL. These rows are correlate inputs rebuilt from state on every
-- GitHub sync, so deleting every row that carries a target_id is safe: the
-- rows that still belong come back on the next sync. The change log holds the
-- same values wherever a target_id changed between syncs.
ALTER TABLE assets DELETE WHERE type = 'declared_tf_resource' AND JSONHas(metadata, 'target_id');

ALTER TABLE asset_change_log DELETE WHERE startsWith(asset_id, 'declared_tf_resource:') AND field = 'meta:target_id';

-- +goose Down
-- The deleted rows are rebuilt by the next sync; there is nothing to restore.
SELECT 1;
