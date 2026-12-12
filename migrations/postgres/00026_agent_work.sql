-- +goose Up
-- Agent work (ADR 104): fixes an agent proposes for a person to decide, the
-- second opinions other agents give on them, and the queue agents read their
-- work from. Nothing here runs a change: an approved proposal is carried out
-- through the executor, which checks the recorded approval itself.

-- An agent is named by the credential it signs in with: "identity:<id>" for a
-- registered agent identity (its access tokens change every exchange), or
-- "key:<id>" for an API key.
CREATE TABLE agent_proposals (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- root_id is the first revision's id; revision counts from 1.
    root_id             uuid        NOT NULL,
    revision            integer     NOT NULL CHECK (revision >= 1),
    supersedes_id       uuid        REFERENCES agent_proposals (id),
    status              text        NOT NULL CHECK (status IN (
                            'pending', 'approved', 'denied', 'changes_requested', 'superseded',
                            'withdrawn', 'executing', 'executed', 'failed', 'outcome_unknown')),
    finding_id          text        NOT NULL DEFAULT '',
    work_item_id        uuid,
    connector_id        text        NOT NULL,
    action              text        NOT NULL,
    params              jsonb       NOT NULL,
    plan                text        NOT NULL,
    plan_hash           text        NOT NULL,
    destructive         boolean     NOT NULL,
    rationale           text        NOT NULL,
    agent               text        NOT NULL,
    proposed_by_user_id uuid        NOT NULL,
    proposed_by         text        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    decided_by_user_id  uuid,
    decided_by          text        NOT NULL DEFAULT '',
    decided_at          timestamptz,
    decision_reason     text        NOT NULL DEFAULT '',
    -- The approver's authority version when they approved, and when the
    -- approval stops counting. Both are set only for an approval.
    approver_authority  bigint,
    approval_expires_at timestamptz,
    executed_at         timestamptz,
    execution_detail    text        NOT NULL DEFAULT '',
    execution_error     text        NOT NULL DEFAULT '',
    UNIQUE (root_id, revision)
);

CREATE INDEX agent_proposals_status_idx ON agent_proposals (status, created_at DESC);
CREATE INDEX agent_proposals_agent_idx ON agent_proposals (agent, status);
CREATE INDEX agent_proposals_finding_idx ON agent_proposals (finding_id) WHERE finding_id <> '';

-- A second opinion on one revision, from an agent other than the proposer or
-- from a person.
CREATE TABLE agent_proposal_reviews (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id  uuid        NOT NULL REFERENCES agent_proposals (id) ON DELETE CASCADE,
    verdict      text        NOT NULL CHECK (verdict IN ('agree', 'disagree', 'needs_changes')),
    notes        text        NOT NULL,
    reviewer     text        NOT NULL,
    reviewer_kind text       NOT NULL CHECK (reviewer_kind IN ('agent', 'person')),
    agent        text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX agent_proposal_reviews_proposal_idx ON agent_proposal_reviews (proposal_id, created_at);

-- The queue. A work item is addressed to one agent, or to any agent ('');
-- exclude_agent keeps a review away from the agent that proposed the fix. An
-- agent claims an item for a lease; one whose lease ran out can be claimed
-- again. Items expire.
CREATE TABLE agent_work_items (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind           text        NOT NULL CHECK (kind IN ('investigate', 'review', 'proposal_decided')),
    status         text        NOT NULL CHECK (status IN ('open', 'claimed', 'done', 'cancelled')),
    subject_kind   text        NOT NULL CHECK (subject_kind IN ('finding', 'asset', 'proposal', '')),
    subject_id     text        NOT NULL DEFAULT '',
    title          text        NOT NULL,
    instructions   text        NOT NULL DEFAULT '',
    assignee       text        NOT NULL DEFAULT '',
    exclude_agent  text        NOT NULL DEFAULT '',
    created_by     text        NOT NULL,
    created_by_kind text       NOT NULL CHECK (created_by_kind IN ('person', 'agent', 'system')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    claimed_by     text        NOT NULL DEFAULT '',
    claimed_at     timestamptz,
    lease_until    timestamptz,
    completed_at   timestamptz,
    result         text        NOT NULL DEFAULT ''
);

CREATE INDEX agent_work_items_queue_idx ON agent_work_items (status, expires_at);
CREATE INDEX agent_work_items_subject_idx ON agent_work_items (subject_kind, subject_id);

-- +goose Down
DROP TABLE agent_work_items;
DROP TABLE agent_proposal_reviews;
DROP TABLE agent_proposals;
