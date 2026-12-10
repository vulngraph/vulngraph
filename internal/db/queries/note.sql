-- name: LockNoteSubject :exec
SELECT pg_advisory_xact_lock(hashtextextended(@subject_kind::text || ':' || @subject_id::text, 0));

-- name: LockAgentNotes :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:agent', 0));

-- name: CountActiveAgentNotes :one
SELECT count(*) FROM notes WHERE author_kind = 'agent' AND expires_at > @now::timestamptz;

-- name: InsertNoteIfRoom :one
INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at)
SELECT @subject_kind::text, @subject_id::text, @body::text, @author::text, @author_kind::text, @status::text, @expires_at::timestamptz
WHERE (
  SELECT count(*) FROM notes
  WHERE subject_kind = @subject_kind::text AND subject_id = @subject_id::text AND expires_at > @now::timestamptz
) < @max_active::bigint
RETURNING *;

-- name: ListActiveNotes :many
SELECT * FROM notes
WHERE subject_kind = $1 AND subject_id = $2 AND expires_at > $3
ORDER BY created_at DESC, id;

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
