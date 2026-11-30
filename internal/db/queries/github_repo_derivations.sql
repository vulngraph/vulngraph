-- name: GetGitHubRepoDerivation :one
SELECT tree_sha, default_branch, derivation_version, payload, stored_at
FROM github_repo_derivations
WHERE connector_id = $1 AND repo = $2 AND kind = $3;

-- name: PutGitHubRepoDerivation :exec
INSERT INTO github_repo_derivations (connector_id, repo, kind, tree_sha, default_branch, derivation_version, payload, stored_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, now())
ON CONFLICT (connector_id, repo, kind) DO UPDATE SET
    tree_sha = EXCLUDED.tree_sha,
    default_branch = EXCLUDED.default_branch,
    derivation_version = EXCLUDED.derivation_version,
    payload = EXCLUDED.payload,
    stored_at = EXCLUDED.stored_at;

-- name: RecordListedGitHubRepos :exec
-- One 'listed' row per repository of a complete listing, so the table knows
-- every repository the connector has seen: one whose read never completed has
-- no derivation, and must still be noticed when it leaves.
INSERT INTO github_repo_derivations (connector_id, repo, kind, tree_sha, default_branch, derivation_version, payload)
SELECT @connector_id::uuid, listed.repo, 'listed', 'listed', '', 0, ''::bytea
FROM unnest(@repos::text[]) AS listed(repo)
ON CONFLICT (connector_id, repo, kind) DO NOTHING;

-- name: MarkDepartedGitHubRepos :exec
-- A repository with rows here that the complete listing no longer returns has
-- left the installation. DO NOTHING keeps the time it was first found gone.
INSERT INTO github_repo_derivations (connector_id, repo, kind, tree_sha, default_branch, derivation_version, payload)
SELECT DISTINCT d.connector_id, d.repo, 'departed', 'departed', '', 0, ''::bytea
FROM github_repo_derivations AS d
WHERE d.connector_id = @connector_id::uuid AND NOT (d.repo = ANY(@repos::text[]))
ON CONFLICT (connector_id, repo, kind) DO NOTHING;

-- name: DeleteDepartedGitHubRepoDerivations :exec
DELETE FROM github_repo_derivations
WHERE connector_id = @connector_id::uuid AND kind <> 'departed' AND NOT (repo = ANY(@repos::text[]));

-- name: DeleteSettledGitHubDepartures :exec
-- A departure is settled when the repository is listed again or the marker
-- has been kept for the whole retention period.
DELETE FROM github_repo_derivations
WHERE connector_id = @connector_id::uuid AND kind = 'departed'
  AND (repo = ANY(@repos::text[]) OR stored_at < @departed_before::timestamptz);

-- name: ListDepartedGitHubRepos :many
SELECT repo FROM github_repo_derivations
WHERE connector_id = @connector_id::uuid AND kind = 'departed'
ORDER BY repo;
