-- +goose Up
-- How each account's live resources split across the repos whose infrastructure
-- code (Terraform state, Kubernetes manifests) declares them, written hourly by
-- the account_iac_rollup job from one estate aggregation. Account claims and
-- claim suggestions read this table, never graph_edges.
--
-- One row per (account, repo, declaring path): repo_path is '' for resources whose
-- edge names no file (Terraform state edges never do) and for the paths a repo has
-- beyond the 20 largest, so the rows of one repo add up to its resources. A row
-- with repo '' says the account had more than 200 repos and the smaller ones were
-- left out. A row with repo '__run__' closes an account's run: it is written after the
-- account's other rows and its resources is how many of them the run wrote. Every row of a run carries the run's computed_at; a reader treats
-- an account whose newest computed_at is older than 3 hours as unknown, so a
-- failed job cannot leave old rows looking current. Rows expire after 7 days.
CREATE TABLE account_iac_rollup (
    account_id  String,
    repo        String,
    repo_path   String,
    resources   UInt64,
    samples     Array(String),
    newest_seen DateTime,
    computed_at DateTime
)
ENGINE = ReplacingMergeTree(computed_at)
ORDER BY (account_id, repo, repo_path)
TTL computed_at + INTERVAL 7 DAY;

-- +goose Down
DROP TABLE account_iac_rollup;
