-- Finding supersession (internal/app/supersede): a re-keyed finding's human
-- state is copied to the finding that supersedes it, once per (old, new) pair.
-- Each copy is the whole row with the finding id (and a fresh row id where the
-- table has one) swapped, so a column added later is carried without a change
-- here. A row the new finding already has is kept: a person acted on it.

-- name: InsertSupersession :execrows
INSERT INTO finding_supersessions (old_id, new_id, reason)
VALUES (@old_id, @new_id, 'rekeyed')
ON CONFLICT (old_id, new_id) DO NOTHING;

-- name: CopySuppressionTo :execrows
INSERT INTO finding_suppressions
SELECT (jsonb_populate_record(NULL::finding_suppressions,
        to_jsonb(s) || jsonb_build_object('finding_id', @new_id::text))).*
FROM finding_suppressions s WHERE s.finding_id = @old_id::text
ON CONFLICT (finding_id) DO NOTHING;

-- name: CopyDecisionVerdictTo :execrows
INSERT INTO decision_verdicts
SELECT (jsonb_populate_record(NULL::decision_verdicts,
        to_jsonb(v) || jsonb_build_object('finding_id', @new_id::text))).*
FROM decision_verdicts v WHERE v.finding_id = @old_id::text
ON CONFLICT (finding_id) DO NOTHING;

-- name: CopyAlertStateTo :execrows
INSERT INTO finding_alert_state
SELECT (jsonb_populate_record(NULL::finding_alert_state,
        to_jsonb(a) || jsonb_build_object('finding_id', @new_id::text))).*
FROM finding_alert_state a WHERE a.finding_id = @old_id::text
ON CONFLICT (finding_id) DO NOTHING;

-- name: CopyReasoningTo :execrows
INSERT INTO reasoning_cache
SELECT (jsonb_populate_record(NULL::reasoning_cache,
        to_jsonb(r) || jsonb_build_object('finding_id', @new_id::text))).*
FROM reasoning_cache r WHERE r.finding_id = @old_id::text
ON CONFLICT (finding_id) DO NOTHING;

-- name: CopyFindingNotesTo :execrows
INSERT INTO notes
SELECT (jsonb_populate_record(NULL::notes,
        to_jsonb(n) || jsonb_build_object('id', gen_random_uuid(), 'subject_id', @new_id::text))).*
FROM notes n WHERE n.subject_kind = 'finding' AND n.subject_id = @old_id::text AND n.expires_at > now();

-- name: CopyCodeFixLinksTo :execrows
INSERT INTO code_fix_links
SELECT (jsonb_populate_record(NULL::code_fix_links,
        to_jsonb(l) || jsonb_build_object('id', gen_random_uuid(), 'finding_id', @new_id::text))).*
FROM code_fix_links l WHERE l.finding_id = @old_id::text
-- Bare DO NOTHING: a link approved through a code_fix proposal is unique on
-- that proposal, so it stays with the finding it was approved for.
ON CONFLICT DO NOTHING;

-- name: ListSupersessionsByNewIDs :many
SELECT old_id, new_id FROM finding_supersessions WHERE new_id = ANY(@new_ids::text[]);

-- name: ListSupersededBy :many
SELECT new_id FROM finding_supersessions WHERE old_id = @old_id ORDER BY new_id;

-- name: ListSupersedes :many
SELECT old_id FROM finding_supersessions WHERE new_id = @new_id ORDER BY old_id;
