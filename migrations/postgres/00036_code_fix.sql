-- +goose Up
-- Code-fix pull requests (ADR 107). A code_fix proposal is a person's yes to
-- "an agent may open a pull request for this plan"; it names no connector and
-- no action, and runs nothing. A link is a pull request an agent opened and
-- Vulngraph read through its own read-only GitHub App, tracked until the
-- finding it was opened for resolves or the pull request is flagged.

ALTER TABLE agent_proposals
    ADD COLUMN kind text NOT NULL DEFAULT 'cloud_action' CHECK (kind IN ('cloud_action', 'code_fix'));

CREATE TABLE code_fix_links (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id     text        NOT NULL,
    -- The asset the finding is on: what a later sync must show changed.
    asset_id       text        NOT NULL,
    repo           text        NOT NULL,
    path           text        NOT NULL DEFAULT '',
    pr_number      integer     NOT NULL CHECK (pr_number >= 1),
    pr_url         text        NOT NULL,
    gate           text        NOT NULL CHECK (gate IN ('pr_review', 'vulngraph_approval')),
    -- Set for the vulngraph_approval gate: the approved code_fix proposal.
    proposal_id    uuid        REFERENCES agent_proposals (id),
    -- The credential that linked it ("identity:<id>", "oauth:<grant id>" or "key:<id>") and its owner.
    agent          text        NOT NULL,
    linked_by      text        NOT NULL,
    -- How many changed files lie outside the planned path.
    outside_files  integer     NOT NULL DEFAULT 0 CHECK (outside_files >= 0),
    pr_state       text        NOT NULL DEFAULT 'open' CHECK (pr_state IN ('open', 'closed', 'merged')),
    merge_commit   text        NOT NULL DEFAULT '',
    merged_at      timestamptz,
    -- '' while undecided; fixed: the finding resolved fixed after the merge;
    -- merged_unchanged: merged and the resource was seen later still unchanged.
    outcome        text        NOT NULL DEFAULT '' CHECK (outcome IN ('', 'fixed', 'merged_unchanged')),
    outcome_at     timestamptz,
    last_polled_at timestamptz,
    poll_error     text        NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (finding_id, repo, pr_number)
);

CREATE INDEX code_fix_links_finding_idx ON code_fix_links (finding_id);
-- The tracking job's work list: links still open, or merged with no final outcome.
CREATE INDEX code_fix_links_track_idx ON code_fix_links (last_polled_at NULLS FIRST)
    WHERE pr_state = 'open' OR (pr_state = 'merged' AND outcome <> 'fixed');

-- +goose Down
DROP TABLE code_fix_links;
ALTER TABLE agent_proposals DROP COLUMN kind;
