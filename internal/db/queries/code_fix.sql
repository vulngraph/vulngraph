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
