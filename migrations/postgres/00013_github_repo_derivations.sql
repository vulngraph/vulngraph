-- +goose Up
-- What the GitHub collector derived from one repository at one default-branch
-- tree. A sync that finds the same tree SHA re-emits these rows instead of
-- fetching every file again. This is a cache: deleting a row only costs one
-- full read of that repository.
CREATE TABLE github_repo_derivations (
    connector_id       uuid        NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
    repo               text        NOT NULL CHECK (repo <> ''),
    kind               text        NOT NULL CHECK (kind <> ''),
    tree_sha           text        NOT NULL CHECK (tree_sha <> ''),
    default_branch     text        NOT NULL,
    derivation_version integer     NOT NULL,
    payload            bytea       NOT NULL,
    stored_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (connector_id, repo, kind)
);

-- +goose Down
DROP TABLE github_repo_derivations;
