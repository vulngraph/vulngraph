-- name: LockSkills :exec
SELECT pg_advisory_xact_lock(hashtextextended('skills', 0));

-- The latest revision of every skill that has not been deleted.
-- name: LatestSkills :many
SELECT * FROM (
  SELECT DISTINCT ON (name) * FROM skills ORDER BY name, revision DESC
) latest
WHERE deleted_at IS NULL
ORDER BY name;

-- The latest revision of one skill, deleted or not: a deleted skill's rows all carry deleted_at.
-- name: LatestSkill :one
SELECT * FROM skills WHERE name = @name::text ORDER BY revision DESC LIMIT 1;

-- name: SkillVersions :many
SELECT * FROM skills WHERE name = @name::text AND deleted_at IS NULL ORDER BY revision DESC LIMIT @max_rows::int;

-- name: NextSkillRevision :one
SELECT (coalesce(max(revision), 0) + 1)::int FROM skills WHERE name = @name::text;

-- name: CountLiveSkills :one
SELECT count(DISTINCT name) FROM skills WHERE deleted_at IS NULL;

-- A new revision supersedes the flags of the older ones.
-- name: ClearSkillFlags :exec
UPDATE skills SET enabled = false, required = false WHERE name = @name::text AND deleted_at IS NULL;

-- name: InsertSkill :one
INSERT INTO skills (name, revision, version, digest, content, installed_by, enabled, required)
VALUES (@name::text, @revision::int, @version::text, @digest::text, @content::text, @installed_by::text, @enabled::boolean, @required::boolean)
RETURNING *;

-- expected is the digest the caller reviewed; NULL skips the check (turning a flag off).
-- name: SetSkillFlags :one
UPDATE skills
SET enabled  = coalesce(sqlc.narg('enabled')::boolean, enabled),
    required = coalesce(sqlc.narg('required')::boolean, required)
WHERE id = (SELECT s.id FROM skills s WHERE s.name = @name::text AND s.deleted_at IS NULL ORDER BY s.revision DESC LIMIT 1)
  AND (sqlc.narg('expected')::text IS NULL OR digest = sqlc.narg('expected')::text)
RETURNING *;

-- name: DeleteSkill :execrows
UPDATE skills SET deleted_at = now(), enabled = false, required = false
WHERE name = @name::text AND deleted_at IS NULL;
