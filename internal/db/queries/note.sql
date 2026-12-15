-- name: LockNoteSubject :exec
SELECT pg_advisory_xact_lock(hashtextextended(@subject_kind::text || ':' || @subject_id::text, 0));

-- name: LockAgentNotes :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:agent', 0));

-- name: LockClaims :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:claims', 0));

-- name: CountActiveAgentNotes :one
SELECT count(*) FROM notes WHERE author_kind = 'agent' AND expires_at > @now::timestamptz;

-- name: CountActiveClaims :one
SELECT count(*) FROM notes WHERE relation <> 'note' AND expires_at > @now::timestamptz;

-- A subject's plain notes and its claims are counted apart: @is_claim picks which.
-- name: InsertNoteIfRoom :one
INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at,
                   relation, value, audience, verify_by, content_hash)
SELECT @subject_kind::text, @subject_id::text, @body::text, @author::text, @author_kind::text, @status::text, @expires_at::timestamptz,
       @relation::text, @value::jsonb, @audience::text[], sqlc.narg('verify_by')::timestamptz, @content_hash::text
WHERE (
  SELECT count(*) FROM notes
  WHERE subject_kind = @subject_kind::text AND subject_id = @subject_id::text AND expires_at > @now::timestamptz
    AND (relation <> 'note') = @is_claim::boolean
) < @max_active::bigint
RETURNING *;

-- name: ListActiveNotes :many
SELECT * FROM notes
WHERE subject_kind = $1 AND subject_id = $2 AND expires_at > $3 AND relation = 'note'
ORDER BY created_at DESC, id;

-- name: ListActiveByRelation :many
SELECT * FROM notes
WHERE relation = @relation::text
  AND (@subject_kind::text = '' OR subject_kind = @subject_kind::text)
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
  AND expires_at > @now::timestamptz
ORDER BY created_at DESC, id
LIMIT @max_rows::int;

-- name: ListActiveClaimsForSubjects :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND expires_at > @now::timestamptz
  AND subject_kind = ANY(@kinds::text[])
  AND subject_id = ANY(@ids::text[])
ORDER BY created_at DESC, id;

-- name: ListActiveClaimsPage :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND expires_at > @now::timestamptz
  AND (@subject_kind::text = '' OR subject_kind = @subject_kind::text)
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT @max_rows::int;

-- Claims by relation, subject and text. Text is matched as words (every non-alphanumeric
-- run is a separator, so "acme/infra" is found by "infra") with full text search over the value.
-- For a caller limited to some accounts (@scoped), only rows whose audience holds "*" or one of
-- its accounts (@audience_any) and whose account subject is one of them come back, so the row
-- limit is spent on rows the caller may be told about; an asset claim still needs its asset's account.
-- name: SearchActiveClaims :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND expires_at > @now::timestamptz
  AND (cardinality(@relations::text[]) = 0 OR relation = ANY(@relations::text[]))
  AND (cardinality(@subject_kinds::text[]) = 0 OR subject_kind = ANY(@subject_kinds::text[]))
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
  AND (NOT @scoped::boolean OR (
        audience && @audience_any::text[]
        AND (subject_kind IN ('estate', 'asset') OR (subject_kind = 'account' AND subject_id = ANY(@scope_accounts::text[])))))
  AND (@search_text::text = '' OR to_tsvector('simple', regexp_replace(value::text, '[^[:alnum:]]+', ' ', 'g'))
        @@ plainto_tsquery('simple', regexp_replace(@search_text::text, '[^[:alnum:]]+', ' ', 'g')))
ORDER BY created_at DESC, id DESC
LIMIT @max_rows::int;

-- The claims least recently checked first, never-checked ones before all; a claim
-- checked at or after @run_started is left out, so one run reaches each claim once.
-- name: ListClaimsForRecheck :many
SELECT n.* FROM notes n
LEFT JOIN note_anchor_checks c ON c.note_id = n.id
WHERE n.subject_kind IN ('asset', 'account')
  AND n.relation = ANY(@relations::text[])
  AND n.expires_at > @now::timestamptz
  AND (c.checked_at IS NULL OR c.checked_at < @run_started::timestamptz)
ORDER BY c.checked_at ASC NULLS FIRST, n.id
LIMIT @max_rows::int;

-- name: ListAnchorChecks :many
SELECT * FROM note_anchor_checks WHERE note_id = ANY(@ids::uuid[]);

-- name: UpsertAnchorCheck :exec
INSERT INTO note_anchor_checks (note_id, state, reason, checked_at, changed_at)
VALUES (@note_id::uuid, @state::text, @reason::text, @checked_at::timestamptz, sqlc.narg('changed_at')::timestamptz)
ON CONFLICT (note_id) DO UPDATE SET
  state      = EXCLUDED.state,
  reason     = EXCLUDED.reason,
  checked_at = EXCLUDED.checked_at,
  changed_at = EXCLUDED.changed_at;

-- name: GetNote :one
SELECT * FROM notes WHERE id = $1;

-- name: ConfirmNote :one
UPDATE notes
SET status = 'confirmed', confirmed_by = @confirmed_by::text, confirmed_at = @now::timestamptz
WHERE id = @id::uuid AND status = 'proposed' AND expires_at > @now::timestamptz
RETURNING *;

-- name: DeleteNote :execrows
DELETE FROM notes WHERE id = $1;

-- name: DeleteExpiredNotes :execrows
DELETE FROM notes WHERE expires_at <= @now::timestamptz;
