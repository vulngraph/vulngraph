-- name: LockNoteSubject :exec
SELECT pg_advisory_xact_lock(hashtextextended(@subject_kind::text || ':' || @subject_id::text, 0));

-- name: LockAgentNotes :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:agent', 0));

-- name: LockClaims :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:claims', 0));

-- name: LockProposals :exec
SELECT pg_advisory_xact_lock(hashtextextended('notes:proposals', 0));

-- name: CountActiveAgentNotes :one
SELECT count(*) FROM notes WHERE author_kind = 'agent' AND relation = 'note' AND expires_at > @now::timestamptz;

-- Declared claims only: an agent's proposals are counted apart, so they can never fill a person's room,
-- and claims read from a repo's file (origin <> '') have their own bound and are not counted at all.
-- name: CountActiveClaims :one
SELECT count(*) FROM notes WHERE relation <> 'note' AND status = 'confirmed' AND origin = '' AND expires_at > @now::timestamptz;

-- name: CountActiveProposals :one
SELECT count(*) FROM notes WHERE relation <> 'note' AND status = 'proposed' AND origin = '' AND expires_at > @now::timestamptz;

-- name: CountActiveProposalsByCredential :one
SELECT count(*) FROM notes
WHERE relation <> 'note' AND status = 'proposed' AND origin = '' AND proposer_credential = @credential::text AND expires_at > @now::timestamptz;

-- A subject's plain notes, its declared claims and its proposals are counted apart: @cap_kind
-- (note, claim or proposal) picks which. Proposals are counted per proposer, so what one
-- principal has stored on a subject says nothing about what another has.
-- name: InsertNoteIfRoom :one
INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at,
                   relation, value, audience, verify_by, content_hash,
                   evidence, proposer_credential, proposer_credential_name, proposer_user_id)
SELECT @subject_kind::text, @subject_id::text, @body::text, @author::text, @author_kind::text, @status::text, @expires_at::timestamptz,
       @relation::text, @value::jsonb, @audience::text[], sqlc.narg('verify_by')::timestamptz, @content_hash::text,
       @evidence::jsonb, @proposer_credential::text, @proposer_credential_name::text, @proposer_user_id::text
WHERE (
  SELECT count(*) FROM notes
  WHERE subject_kind = @subject_kind::text AND subject_id = @subject_id::text AND expires_at > @now::timestamptz AND origin = ''
    AND CASE @cap_kind::text
          WHEN 'note' THEN relation = 'note'
          WHEN 'claim' THEN relation <> 'note' AND status = 'confirmed'
          ELSE relation <> 'note' AND status = 'proposed' AND proposer_credential = @proposer_credential::text
        END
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
  AND (relation = 'note' OR status = 'confirmed')
ORDER BY created_at DESC, id
LIMIT @max_rows::int;

-- name: ListActiveRelationPage :many
SELECT * FROM notes
WHERE relation = @relation::text
  AND (@subject_kind::text = '' OR subject_kind = @subject_kind::text)
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
  AND expires_at > @now::timestamptz
  AND (relation = 'note' OR status = 'confirmed')
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT @max_rows::int;

-- An agent's proposal is returned only to the credential that made it (@viewer; '' is nobody);
-- a claim read from a repo's file (origin <> '') is a lead for everyone who may see it.
-- name: ListActiveClaimsForSubjects :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND (status = 'confirmed' OR origin <> '' OR (@viewer::text <> '' AND proposer_credential = @viewer::text))
  AND expires_at > @now::timestamptz
  AND subject_kind = ANY(@kinds::text[])
  AND subject_id = ANY(@ids::text[])
ORDER BY created_at DESC, id;

-- name: ListActiveClaimsPage :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND status = 'confirmed'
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
-- A proposal is returned only to the credential that made it (@viewer; '' is nobody), except a claim
-- read from a repo's file (origin <> '').
-- name: SearchActiveClaims :many
SELECT * FROM notes
WHERE relation <> 'note'
  AND (status = 'confirmed' OR origin <> '' OR (@viewer::text <> '' AND proposer_credential = @viewer::text))
  AND expires_at > @now::timestamptz
  AND (cardinality(@relations::text[]) = 0 OR relation = ANY(@relations::text[]))
  AND (cardinality(@subject_kinds::text[]) = 0 OR subject_kind = ANY(@subject_kinds::text[]))
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
  AND (NOT @scoped::boolean OR (
        (audience && @audience_any::text[] OR (status = 'proposed' AND origin = ''))
        AND (subject_kind IN ('estate', 'asset', 'repo') OR (subject_kind = 'account' AND subject_id = ANY(@scope_accounts::text[])))))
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

-- Agents' and importers' proposals, or with @from_file the leads read from repo files, which are listed
-- apart so a repo cannot push a person's review of an agent's proposal out of the page.
-- name: ListProposedClaims :many
SELECT * FROM notes
WHERE relation <> 'note' AND status = 'proposed' AND expires_at > @now::timestamptz
  AND ((origin <> '') = @from_file::boolean)
ORDER BY created_at DESC, id DESC
LIMIT @max_rows::int;

-- A later proposal of the same claim by another credential is recorded as a citation, at most 10.
-- name: AddNoteCitation :execrows
UPDATE notes
SET citations = array_append(citations, @credential::text)
WHERE id = @id::uuid AND proposer_credential <> @credential::text
  AND NOT (@credential::text = ANY(citations)) AND cardinality(citations) < 10;

-- A fix is recorded once: a claim that already records this fix or a later one is left alone.
-- name: SetOutcomeVerified :execrows
UPDATE notes SET verified_by_outcome_at = @fixed_at::timestamptz, verify_by = @verify_by::timestamptz
WHERE id = @id::uuid AND status = 'confirmed' AND expires_at > @now::timestamptz
  AND (verified_by_outcome_at IS NULL OR verified_by_outcome_at < @fixed_at::timestamptz);

-- name: UpsertKnowledgeGap :exec
INSERT INTO knowledge_gaps (day, subject_kind, subject_id, account, lookups, credentials)
VALUES (@day::date, @subject_kind::text, @subject_id::text, @account::text, 1, ARRAY[@credential::text])
ON CONFLICT (day, subject_kind, subject_id) DO UPDATE SET
  lookups = knowledge_gaps.lookups + 1,
  account = EXCLUDED.account,
  credentials = CASE
    WHEN @credential::text = ANY(knowledge_gaps.credentials) OR cardinality(knowledge_gaps.credentials) >= @max_credentials::int
      THEN knowledge_gaps.credentials
    ELSE array_append(knowledge_gaps.credentials, @credential::text)
  END;

-- Subjects asked about since @since by at least @min_credentials distinct credentials, most looked-up first.
-- name: TopKnowledgeGaps :many
WITH creds AS (
  SELECT subject_kind, subject_id, count(DISTINCT cred)::bigint AS n
  FROM knowledge_gaps, unnest(credentials) AS cred
  WHERE day >= @since::date
  GROUP BY subject_kind, subject_id
), looks AS (
  SELECT subject_kind, subject_id, max(account)::text AS account, sum(lookups)::bigint AS lookups,
         bool_or(cardinality(credentials) >= @max_credentials::int)::boolean AS credentials_at_least
  FROM knowledge_gaps
  WHERE day >= @since::date
  GROUP BY subject_kind, subject_id
)
SELECT l.subject_kind, l.subject_id, l.account, l.lookups, c.n AS credentials, l.credentials_at_least
FROM looks l JOIN creds c USING (subject_kind, subject_id)
WHERE c.n >= @min_credentials::bigint
ORDER BY l.lookups DESC, l.subject_id
LIMIT @max_rows::int;

-- name: DeleteKnowledgeGapsBefore :execrows
DELETE FROM knowledge_gaps WHERE day < @before::date;

-- name: GetNote :one
SELECT * FROM notes WHERE id = $1;

-- Accepting names the content hash that was reviewed; a plain note's is ''. A reviewer's audience, when
-- they chose one, replaces the claim's, with the hash that goes with it.
-- name: ConfirmNote :one
UPDATE notes
SET status = 'confirmed', confirmed_by = @confirmed_by::text, confirmed_at = @now::timestamptz,
    audience = COALESCE(sqlc.narg('audience')::text[], audience),
    content_hash = COALESCE(sqlc.narg('content_hash')::text, content_hash)
WHERE id = @id::uuid AND status = 'proposed' AND content_hash = @if_hash::text AND expires_at > @now::timestamptz
RETURNING *;

-- name: CountActiveClaimsOnSubject :one
SELECT count(*) FROM notes
WHERE subject_kind = @subject_kind::text AND subject_id = @subject_id::text
  AND relation <> 'note' AND status = 'confirmed' AND origin = '' AND expires_at > @now::timestamptz;

-- name: DeleteNote :execrows
DELETE FROM notes WHERE id = $1;

-- name: DeleteExpiredNotes :execrows
DELETE FROM notes WHERE expires_at <= @now::timestamptz;

-- Claims read from repo files. A repo's rows are all of them, expired ones too, so a re-read can reuse a row.
-- name: ListSyncedClaims :many
SELECT * FROM notes WHERE origin <> '' AND origin_ref = @origin_ref::text ORDER BY created_at, id;

-- name: ListSyncedRepos :many
SELECT DISTINCT ON (origin_ref) origin_ref::text AS origin_ref, origin_name::text AS origin_name, origin_ref_id::text AS origin_ref_id
FROM notes WHERE origin <> '' ORDER BY origin_ref, created_at DESC;

-- name: UpsertSyncTombstone :exec
INSERT INTO note_sync_tombstones (origin_ref, origin_ref_id, sync_key, anchor)
VALUES (@origin_ref::text, @origin_ref_id::text, @sync_key::text, @anchor::text)
ON CONFLICT (origin_ref, sync_key) DO UPDATE SET origin_ref_id = EXCLUDED.origin_ref_id, anchor = EXCLUDED.anchor, created_at = now();

-- name: ListSyncTombstones :many
SELECT * FROM note_sync_tombstones WHERE origin_ref = @origin_ref::text;

-- An empty @keys with @all false deletes nothing.
-- name: DeleteSyncTombstones :exec
DELETE FROM note_sync_tombstones WHERE origin_ref = @origin_ref::text AND (@every::boolean OR sync_key = ANY(@keys::text[]));

-- name: UpsertIgnoredRepo :exec
INSERT INTO note_sync_ignored (origin_ref, set_by) VALUES (@origin_ref::text, @set_by::text)
ON CONFLICT (origin_ref) DO UPDATE SET set_by = EXCLUDED.set_by, created_at = now();

-- name: DeleteIgnoredRepo :exec
DELETE FROM note_sync_ignored WHERE origin_ref = @origin_ref::text;

-- name: ListIgnoredRepos :many
SELECT origin_ref::text FROM note_sync_ignored ORDER BY origin_ref;

-- name: InsertSyncedClaim :one
INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at, relation, value, audience,
                   verify_by, content_hash, origin, origin_ref, origin_ref_id, origin_name, anchor)
VALUES (@subject_kind::text, @subject_id::text, '', @author::text, 'sync', @status::text, @expires_at::timestamptz,
        @relation::text, @value::jsonb, @audience::text[], @expires_at::timestamptz, @content_hash::text,
        @origin::text, @origin_ref::text, @origin_ref_id::text, @origin_name::text, @anchor::text)
RETURNING *;

-- A claim that the file still declares: new anchor, a later expiry, and the file is read again. A claim
-- nobody has accepted follows the file's audience; an attested one keeps the audience its reviewer chose.
-- name: RenewSyncedClaim :exec
UPDATE notes
SET anchor = @anchor::text, expires_at = @expires_at::timestamptz, verify_by = @expires_at::timestamptz,
    source_unread_at = NULL,
    audience = CASE WHEN @follow_audience::boolean THEN @audience::text[] ELSE audience END,
    content_hash = CASE WHEN @follow_audience::boolean THEN @content_hash::text ELSE content_hash END
WHERE id = @id::uuid AND origin <> '';

-- name: DeleteSyncedClaims :execrows
DELETE FROM notes WHERE origin <> '' AND id = ANY(@ids::uuid[]);

-- name: MarkSyncedUnread :execrows
UPDATE notes SET source_unread_at = @now::timestamptz
WHERE origin <> '' AND origin_ref = @origin_ref::text AND source_unread_at IS NULL;

-- A person's confirmed claims, for the YAML export: what a repo's file declares is read from the repo, not exported.
-- name: ListDeclaredClaims :many
SELECT * FROM notes
WHERE relation <> 'note' AND status = 'confirmed' AND origin = '' AND expires_at > @now::timestamptz
ORDER BY subject_kind, subject_id, relation, created_at, id
LIMIT @max_rows::int;

-- name: CarryFindingNotesFrom :execrows
-- Copies a re-keyed finding's unexpired notes and claims to the finding that
-- supersedes it (internal/app/supersede). Each copy's id is derived from the
-- note and the new finding, so a second run inserts nothing.
INSERT INTO notes (id, subject_kind, subject_id, body, author, author_kind, status, created_at, expires_at, confirmed_by, confirmed_at, relation, value, audience, verify_by, content_hash, evidence, proposer_credential, proposer_credential_name, proposer_user_id, citations, verified_by_outcome_at, origin, origin_ref, origin_ref_id, origin_name, anchor, source_unread_at)
SELECT md5(n.id::text || '/' || @new_id::text)::uuid, n.subject_kind, @new_id::text, n.body, n.author, n.author_kind, n.status, n.created_at, n.expires_at, n.confirmed_by, n.confirmed_at, n.relation, n.value, n.audience, n.verify_by, n.content_hash, n.evidence, n.proposer_credential, n.proposer_credential_name, n.proposer_user_id, n.citations, n.verified_by_outcome_at, n.origin, n.origin_ref, n.origin_ref_id, n.origin_name, n.anchor, n.source_unread_at
FROM notes n WHERE n.subject_kind = 'finding' AND n.subject_id = @old_id::text AND n.expires_at > now()
ON CONFLICT DO NOTHING;
