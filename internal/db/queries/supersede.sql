-- Finding supersession (internal/app/supersede): which re-keyed finding each
-- finding replaced. The copies of human state live with the tables they copy
-- (Carry*From in suppress.sql, decision_verdicts.sql, note.sql,
-- enrichcache.sql, reasoncache.sql and code_fix.sql); the pair is recorded
-- last, once every copy succeeded.

-- name: InsertSupersession :execrows
INSERT INTO finding_supersessions (old_id, new_id, reason, old_first_seen)
VALUES (@old_id, @new_id, 'rekeyed', @old_first_seen)
ON CONFLICT (old_id, new_id) DO NOTHING;

-- name: ListSupersessionsByNewIDs :many
SELECT old_id, new_id, old_first_seen FROM finding_supersessions WHERE new_id = ANY(@new_ids::text[]);

-- name: ListSupersessionsByOldIDs :many
SELECT old_id, new_id FROM finding_supersessions WHERE old_id = ANY(@old_ids::text[]);

-- name: MarkPredecessorChecked :exec
-- A re-keyed finding whose predecessor was looked for and never recorded:
-- nothing to carry, and nothing to look for again.
INSERT INTO finding_supersession_checks (new_id)
SELECT unnest(@new_ids::text[])
ON CONFLICT (new_id) DO NOTHING;

-- name: ListPredecessorChecked :many
SELECT new_id FROM finding_supersession_checks WHERE new_id = ANY(@new_ids::text[]);

-- name: ListSupersededBy :many
SELECT new_id FROM finding_supersessions WHERE old_id = @old_id ORDER BY new_id;

-- name: ListSupersedes :many
SELECT old_id FROM finding_supersessions WHERE new_id = @new_id ORDER BY old_id;
