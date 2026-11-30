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
