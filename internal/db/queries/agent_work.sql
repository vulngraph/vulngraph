-- name: LockAgentWork :exec
-- Serialises the inserts that count against a cap (open proposals per agent,
-- open work items in total), so concurrent submissions cannot all see room.
SELECT pg_advisory_xact_lock(hashtext('agent_work'));

-- name: InsertAgentProposal :one
INSERT INTO agent_proposals (
    id, root_id, revision, supersedes_id, status, kind, finding_id, work_item_id, connector_id, action,
    params, plan, plan_hash, destructive, rationale, agent, proposed_by_user_id, proposed_by,
    created_at, updated_at
) VALUES (
    @id, @root_id, @revision, sqlc.narg('supersedes_id'), 'pending', @kind, @finding_id, sqlc.narg('work_item_id'),
    @connector_id, @action, @params, @plan, @plan_hash, @destructive, @rationale, @agent,
    @proposed_by_user_id, @proposed_by, @now::timestamptz, @now::timestamptz
)
RETURNING *;

-- name: GetAgentProposal :one
SELECT * FROM agent_proposals WHERE id = @id;

-- name: ListAgentProposals :many
-- Newest first, optionally by status and by the agent that proposed them,
-- after the cursor (the last row of the page before) when one is given.
SELECT * FROM agent_proposals
WHERE (cardinality(@statuses::text[]) = 0 OR status = ANY(@statuses::text[]))
  AND (@agent::text = '' OR agent = @agent::text)
  AND (@finding_id::text = '' OR finding_id = @finding_id::text)
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT @lim;

-- name: CountOpenAgentProposals :one
-- An approval that ran out no longer holds a place: it can never run.
SELECT count(*) FROM agent_proposals
WHERE agent = @agent
  AND (status IN ('pending', 'changes_requested', 'executing')
       OR (status = 'approved' AND approval_expires_at > @now::timestamptz));

-- name: CountOpenReviewRequests :one
SELECT count(*) FROM agent_work_items
WHERE kind = 'review' AND subject_id = @subject_id AND status IN ('open', 'claimed') AND expires_at > @now::timestamptz;

-- name: MarkStaleAgentExecutions :many
-- A run cut off between its start and its recorded result (the process
-- died): its outcome is unknown, never still executing.
UPDATE agent_proposals SET
    status = 'outcome_unknown', executed_at = @now::timestamptz,
    execution_error = 'the run was cut off before its result was recorded; check the resource in the cloud console',
    updated_at = @now::timestamptz
WHERE status = 'executing' AND updated_at < @started_before::timestamptz
RETURNING id;

-- name: DecideAgentProposal :one
-- A person's decision on a pending proposal. Only a pending one can be decided.
UPDATE agent_proposals SET
    status = @status, decided_by_user_id = @decided_by_user_id, decided_by = @decided_by,
    decided_at = @now::timestamptz, decision_reason = @decision_reason,
    approver_authority = sqlc.narg('approver_authority'), approval_expires_at = sqlc.narg('approval_expires_at'),
    updated_at = @now::timestamptz
WHERE id = @id AND status = 'pending'
RETURNING *;

-- name: CloseAgentProposal :one
-- Superseded by a revision, or withdrawn by its agent: only while nothing has
-- run.
UPDATE agent_proposals SET status = @status, updated_at = @now::timestamptz
WHERE id = @id AND status IN ('pending', 'approved', 'changes_requested')
RETURNING *;

-- name: StartAgentProposalExecution :one
-- The single run of an approved proposal: only one caller moves it to
-- executing, and only while its approval counts. A code_fix proposal never
-- runs anything (ADR 107): the kind is refused here as well as in the service.
UPDATE agent_proposals SET status = 'executing', updated_at = @now::timestamptz
WHERE id = @id AND status = 'approved' AND kind = 'cloud_action' AND approval_expires_at > @now::timestamptz
RETURNING *;

-- name: FinishAgentProposalExecution :one
UPDATE agent_proposals SET
    status = @status, executed_at = @now::timestamptz, execution_detail = @execution_detail,
    execution_error = @execution_error, updated_at = @now::timestamptz
WHERE id = @id AND status = 'executing'
RETURNING *;

-- name: InsertAgentProposalReview :one
INSERT INTO agent_proposal_reviews (proposal_id, verdict, notes, reviewer, reviewer_kind, agent, created_at)
VALUES (@proposal_id, @verdict, @notes, @reviewer, @reviewer_kind, @agent, @now::timestamptz)
RETURNING *;

-- name: ListAgentProposalReviews :many
SELECT * FROM agent_proposal_reviews WHERE proposal_id = @proposal_id ORDER BY created_at;

-- name: ListAgentProposalReviewsFor :many
-- The reviews of a page of proposals in one read. Each proposal holds at
-- most MaxReviewsPerProposal, so the read is bounded by the page.
SELECT * FROM agent_proposal_reviews WHERE proposal_id = ANY(@proposal_ids::uuid[]) ORDER BY proposal_id, created_at;

-- name: CountAgentProposalReviews :one
SELECT count(*) FROM agent_proposal_reviews WHERE proposal_id = @proposal_id;

-- name: InsertAgentWorkItem :one
INSERT INTO agent_work_items (
    kind, status, subject_kind, subject_id, title, instructions, assignee, exclude_agent,
    created_by, created_by_kind, created_at, expires_at
) VALUES (
    @kind, 'open', @subject_kind, @subject_id, @title, @instructions, @assignee, @exclude_agent,
    @created_by, @created_by_kind, @now::timestamptz, @expires_at::timestamptz
)
RETURNING *;

-- name: GetAgentWorkItem :one
SELECT * FROM agent_work_items WHERE id = @id;

-- name: CountOpenAgentWorkItems :one
SELECT count(*) FROM agent_work_items WHERE status IN ('open', 'claimed') AND expires_at > @now::timestamptz;

-- name: ListAgentWorkForAgent :many
-- What one agent can see in its queue: unexpired items addressed to it or,
-- unless assigned_only, to any agent (but not ones that exclude it), open or
-- with a lapsed lease, and the ones it holds. Oldest first. An agent limited
-- to some accounts (assigned_only) sees only what a person, or the system
-- about its own proposals, addressed to it: another agent's review request
-- could name a change in any account.
SELECT * FROM agent_work_items
WHERE expires_at > @now::timestamptz
  AND (assignee = @agent::text OR (assignee = '' AND NOT @assigned_only::boolean))
  AND (NOT @assigned_only::boolean OR created_by_kind <> 'agent')
  AND exclude_agent <> @agent::text
  AND (status = 'open' OR (status = 'claimed' AND (lease_until <= @now::timestamptz OR claimed_by = @agent::text)))
  AND (cardinality(@kinds::text[]) = 0 OR kind = ANY(@kinds::text[]))
ORDER BY created_at
LIMIT @lim;

-- name: ListAgentWorkItems :many
-- Every item, newest first, optionally by status: what a person sees. After
-- the cursor (the last row of the page before) when one is given.
SELECT * FROM agent_work_items
WHERE (cardinality(@statuses::text[]) = 0 OR status = ANY(@statuses::text[]))
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT @lim;

-- name: ClaimAgentWorkItem :one
UPDATE agent_work_items SET
    status = 'claimed', claimed_by = @agent::text, claimed_at = @now::timestamptz, lease_until = @lease_until::timestamptz
WHERE id = @id AND expires_at > @now::timestamptz
  AND (assignee = @agent::text OR (assignee = '' AND NOT @assigned_only::boolean))
  AND (NOT @assigned_only::boolean OR created_by_kind <> 'agent')
  AND exclude_agent <> @agent::text
  AND (status = 'open' OR (status = 'claimed' AND (lease_until <= @now::timestamptz OR claimed_by = @agent::text)))
RETURNING *;

-- name: CompleteAgentWorkItem :one
UPDATE agent_work_items SET status = 'done', completed_at = @now::timestamptz, result = @result
WHERE id = @id AND status = 'claimed' AND claimed_by = @agent::text AND lease_until > @now::timestamptz
RETURNING *;

-- name: ReleaseAgentWorkItem :one
UPDATE agent_work_items SET status = 'open', claimed_by = '', claimed_at = NULL, lease_until = NULL
WHERE id = @id AND status = 'claimed' AND claimed_by = @agent::text
RETURNING *;

-- name: CancelAgentWorkItem :one
UPDATE agent_work_items SET status = 'cancelled', completed_at = @now::timestamptz
WHERE id = @id AND status IN ('open', 'claimed')
RETURNING *;

-- name: CancelAgentWorkForSubject :exec
-- A superseded or closed proposal's open reviews are moot.
UPDATE agent_work_items SET status = 'cancelled', completed_at = @now::timestamptz
WHERE subject_kind = @subject_kind AND subject_id = @subject_id AND kind = @kind
  AND status IN ('open', 'claimed');

-- name: ListExecutedAgentProposals :many
-- Cloud actions that ran, newest execution first. A code_fix proposal runs
-- nothing, so it is never an execution.
SELECT * FROM agent_proposals
WHERE status = 'executed' AND kind <> 'code_fix' AND executed_at > @since::timestamptz
ORDER BY executed_at DESC
LIMIT @lim;
