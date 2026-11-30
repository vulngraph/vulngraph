-- +goose Up
-- Declared rows are retired per repository: a stored hash is matched to its
-- "<repository>/github:declared-*" scope by region. Hashes written before the
-- GitHub collector stamped the repository there hold '', which no scope
-- covers, so a row whose declaration is already gone (or whose id format has
-- since changed) would never be retired. The repository is the second
-- ':'-separated field of every such id.
UPDATE connector_asset_hashes
SET region = split_part(asset_id, ':', 2)
WHERE region = ''
  AND asset_type IN ('declared_k8s_workload', 'declared_tf_resource', 'declared_image_build', 'declared_cloud_identity')
  AND split_part(asset_id, ':', 1) = asset_type
  AND split_part(asset_id, ':', 2) LIKE '%/%'
  AND connector_id IN (SELECT id FROM connectors WHERE type = 'github');

-- +goose Down
-- The collector stamps the same value from now on; there is nothing to restore.
SELECT 1;
