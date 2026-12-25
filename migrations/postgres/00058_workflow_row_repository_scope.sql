-- +goose Up
-- Workflow rows are retired per repository: a stored hash is matched to its
-- "<repository>/github:repo-workflows" scope by region, as declared rows are
-- (00014). Hashes written before the GitHub collector stamped the repository
-- there hold 'global' (github_workflow, github_workflow_reference) or ''
-- (declared_ci_access), which no such scope covers, so the ghosts that built
-- up while workflow retirement could not run would never be retired.
--
-- A workflow id is "github:<base url>:workflow:<repository>:<path>:<digest>"
-- and a reference id extends it, so the repository is the first
-- ':'-separated field after ":workflow:". A CI access id is
-- "declared_ci_access:<repository>:...". A repository name holds no ':'.
UPDATE connector_asset_hashes
SET region = split_part(split_part(asset_id, ':workflow:', 2), ':', 1)
WHERE region IN ('global', '')
  AND asset_type IN ('github_workflow', 'github_workflow_reference')
  AND asset_id LIKE 'github:%:workflow:%'
  AND split_part(split_part(asset_id, ':workflow:', 2), ':', 1) LIKE '%/%'
  AND connector_id IN (SELECT id FROM connectors WHERE type = 'github');

UPDATE connector_asset_hashes
SET region = split_part(asset_id, ':', 2)
WHERE region IN ('global', '')
  AND asset_type = 'declared_ci_access'
  AND split_part(asset_id, ':', 1) = asset_type
  AND split_part(asset_id, ':', 2) LIKE '%/%'
  AND connector_id IN (SELECT id FROM connectors WHERE type = 'github');

-- +goose Down
-- The collector stamps the same value from now on; there is nothing to restore.
SELECT 1;
