-- name: InsertCodeFixLink :one
-- Idempotent: linking the same pull request to the same finding again returns
-- the row that is there.
INSERT INTO code_fix_links (
    finding_id, asset_id, repo, path, pr_number, pr_url, gate, proposal_id, agent, linked_by,
    outside_files, outside_incomplete, base_ref, pr_created_at, pr_author,
    pr_state, merge_commit, merged_at, created_at, updated_at
) VALUES (
    @finding_id, @asset_id, @repo, @path, @pr_number, @pr_url, @gate, sqlc.narg('proposal_id'), @agent, @linked_by,
    @outside_files, @outside_incomplete, @base_ref, sqlc.narg('pr_created_at'), @pr_author,
    @pr_state, @merge_commit, sqlc.narg('merged_at'), @now::timestamptz, @now::timestamptz
)
ON CONFLICT (finding_id, repo, pr_number) DO UPDATE SET updated_at = code_fix_links.updated_at
RETURNING *;

-- name: CountCodeFixLinksForFinding :one
SELECT count(*) FROM code_fix_links WHERE finding_id = @finding_id;

-- name: ListCodeFixLinksForFinding :many
SELECT * FROM code_fix_links WHERE finding_id = @finding_id ORDER BY created_at DESC;

-- name: ListCodeFixLinksToTrack :many
-- Links still open or closed (a closed one may be reopened), or merged without
-- a final outcome, created since the cutoff; the least recently polled first,
-- so a bounded run works through all.
SELECT * FROM code_fix_links
WHERE created_at > @since::timestamptz
  AND (pr_state IN ('open', 'closed') OR (pr_state = 'merged' AND outcome <> 'fixed'))
ORDER BY last_polled_at NULLS FIRST, created_at
LIMIT @lim;

-- name: RecordCodeFixPoll :one
-- A merged pull request stays merged, and merged_at is set once.
UPDATE code_fix_links SET
    pr_state = @pr_state, merge_commit = @merge_commit, merged_at = COALESCE(merged_at, sqlc.narg('merged_at')),
    last_polled_at = @now::timestamptz, poll_error = '', updated_at = @now::timestamptz
WHERE id = @id AND pr_state <> 'merged'
RETURNING *;

-- name: RecordCodeFixPollMark :exec
-- A poll that changed nothing, or failed: only when it was last tried.
UPDATE code_fix_links SET last_polled_at = @now::timestamptz, poll_error = @poll_error
WHERE id = @id;

-- name: RecordCodeFixOutcome :one
-- Idempotent: a repeat of the same outcome changes nothing (no row), and a
-- fixed link stays fixed.
UPDATE code_fix_links SET outcome = @outcome, outcome_at = @now::timestamptz, updated_at = @now::timestamptz
WHERE id = @id AND outcome <> 'fixed' AND outcome <> @outcome
RETURNING *;

-- name: StopTrackingCodeFixLinks :execrows
-- Links past the tracking window with no final result say so, rather than
-- staying "open" for ever: still not merged, or merged and never judged.
UPDATE code_fix_links SET poll_error = @poll_error, updated_at = @now::timestamptz
WHERE created_at <= @since::timestamptz
  AND poll_error <> @poll_error
  AND (pr_state IN ('open', 'closed') OR (pr_state = 'merged' AND outcome = ''));

-- name: InsertCodeFixTag :one
INSERT INTO code_fix_tags (
    token, branch, finding_id, repo, path, proposal_id, agent, issued_by_user_id, issuer_authority, created_at, expires_at
) VALUES (
    @token, @branch, @finding_id, @repo, @path, sqlc.narg('proposal_id'), @agent, @issued_by_user_id, @issuer_authority,
    @now::timestamptz, @expires_at
)
RETURNING *;

-- name: ActiveCodeFixTag :one
-- The tag already issued for the same work, so a repeated plan returns it.
SELECT * FROM code_fix_tags
WHERE finding_id = @finding_id AND repo = @repo AND path = @path AND agent = @agent
  AND proposal_id IS NOT DISTINCT FROM sqlc.narg('proposal_id')
  AND consumed_at IS NULL AND expires_at > @now::timestamptz
ORDER BY created_at DESC
LIMIT 1;

-- name: CountActiveCodeFixTags :one
SELECT count(*) FROM code_fix_tags
WHERE finding_id = @finding_id AND consumed_at IS NULL AND expires_at > @now::timestamptz;

-- name: ListOutstandingCodeFixTags :many
-- Tags still waiting for a pull request, the longest unscanned first, skipping
-- those whose pull request was refused recently.
SELECT * FROM code_fix_tags
WHERE consumed_at IS NULL AND expires_at > @now::timestamptz
  AND (last_refused_at IS NULL OR last_refused_at < @refused_before::timestamptz)
ORDER BY last_scanned_at NULLS FIRST, created_at
LIMIT @lim;

-- name: ConsumeCodeFixTag :exec
UPDATE code_fix_tags SET consumed_at = @now::timestamptz WHERE id = @id AND consumed_at IS NULL;

-- name: RefuseCodeFixTag :exec
UPDATE code_fix_tags SET last_refused_at = @now::timestamptz WHERE id = @id;

-- name: ScanCodeFixTags :exec
UPDATE code_fix_tags SET last_scanned_at = @now::timestamptz WHERE id = ANY(@ids::uuid[]);

-- name: RecordCodeFixFiles :exec
UPDATE code_fix_links SET files = @files::text[], files_complete = @complete WHERE id = @id;

-- name: UpsertCodeFixPrecedent :exec
-- One row per finding. A stronger channel replaces a weaker one (pr over
-- executor over out_of_band); a weaker or equal one changes nothing.
INSERT INTO code_fix_precedents (
    finding_id, check_id, channel, asset_id, account_id, repo, path, pr_url, files, action, fixed_at, recorded_at
) VALUES (
    @finding_id, @check_id, @channel, @asset_id, @account_id, @repo, @path, @pr_url, @files::text[], @action, @fixed_at,
    @now::timestamptz
)
ON CONFLICT (finding_id) DO UPDATE SET
    check_id = EXCLUDED.check_id, channel = EXCLUDED.channel, asset_id = EXCLUDED.asset_id, account_id = EXCLUDED.account_id,
    repo = EXCLUDED.repo, path = EXCLUDED.path, pr_url = EXCLUDED.pr_url, files = EXCLUDED.files, action = EXCLUDED.action,
    fixed_at = EXCLUDED.fixed_at, recorded_at = EXCLUDED.recorded_at
WHERE (CASE EXCLUDED.channel WHEN 'pr' THEN 3 WHEN 'executor' THEN 2 ELSE 1 END)
    > (CASE code_fix_precedents.channel WHEN 'pr' THEN 3 WHEN 'executor' THEN 2 ELSE 1 END);

-- name: ListCodeFixPrecedentsForCheck :many
-- Scoped: only those in the accounts that name no repo (a repo belongs to no account).
SELECT * FROM code_fix_precedents
WHERE check_id = @check_id AND fixed_at > @since::timestamptz
  AND (NOT @scoped::boolean OR (channel <> 'pr' AND account_id = ANY(@accounts::text[])))
ORDER BY fixed_at DESC
LIMIT @lim;

-- name: CountCodeFixPrecedentChannels :many
SELECT channel, count(*) AS n FROM code_fix_precedents
WHERE check_id = @check_id AND fixed_at > @since::timestamptz
  AND (NOT @scoped::boolean OR (channel <> 'pr' AND account_id = ANY(@accounts::text[])))
GROUP BY channel
ORDER BY n DESC, channel;

-- name: ListCodeFixPrecedentChannels :many
-- The strongest recorded channel of each of these findings.
SELECT finding_id, channel FROM code_fix_precedents WHERE finding_id = ANY(@ids::text[]);

-- name: CodeFixKeyCredential :one
SELECT scopes, expires_at, allowed_tools, allowed_accounts FROM api_keys WHERE id = @id::uuid;

-- name: CodeFixIdentityCredential :one
SELECT scope, enabled, allowed_tools, allowed_accounts FROM agent_identities WHERE id = @id::uuid;

-- name: CodeFixGrantCredential :one
SELECT scope, revoked_at, allowed_tools, allowed_accounts FROM oauth_grants WHERE id = @id::uuid;

-- name: CarryCodeFixLinksFrom :execrows
-- Copies a re-keyed finding's code-fix links to the finding that supersedes it
-- (internal/app/supersede). Each copy's id is derived from the link and the
-- new finding, so a second run inserts nothing. A link approved through a
-- code_fix proposal is unique on that proposal, so it stays with the finding
-- it was approved for.
INSERT INTO code_fix_links (id, finding_id, asset_id, repo, path, pr_number, pr_url, gate, proposal_id, agent, linked_by, outside_files, pr_state, merge_commit, merged_at, outcome, outcome_at, last_polled_at, poll_error, created_at, updated_at, base_ref, pr_created_at, pr_author, outside_incomplete, files, files_complete)
SELECT md5(l.id::text || '/' || @new_id::text)::uuid, @new_id::text, l.asset_id, l.repo, l.path, l.pr_number, l.pr_url, l.gate, l.proposal_id, l.agent, l.linked_by, l.outside_files, l.pr_state, l.merge_commit, l.merged_at, l.outcome, l.outcome_at, l.last_polled_at, l.poll_error, l.created_at, l.updated_at, l.base_ref, l.pr_created_at, l.pr_author, l.outside_incomplete, l.files, l.files_complete
FROM code_fix_links l WHERE l.finding_id = @old_id::text
ON CONFLICT DO NOTHING;
