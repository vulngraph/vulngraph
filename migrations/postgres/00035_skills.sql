-- +goose Up
-- Estate-installed agent skills (investigation procedures an agent loads over
-- MCP). A skill is installed like software: the content is stored whole with
-- its sha256 digest, and an update is a NEW row (revision + 1), never an edit,
-- so every version an agent could have loaded stays for audit. Flags live on
-- the latest revision only; installing a new one clears them on the old.
-- delete marks every revision deleted_at and keeps the text. The built-in
-- skills ship in the binary and are not stored here.
CREATE TABLE IF NOT EXISTS skills (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text        NOT NULL CHECK (name ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND char_length(name) <= 64),
    revision     integer     NOT NULL CHECK (revision >= 1),
    version      text        NOT NULL CHECK (char_length(version) BETWEEN 1 AND 64),
    digest       text        NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    content      text        NOT NULL CHECK (octet_length(content) <= 65536),
    installed_by text        NOT NULL,
    installed_at timestamptz NOT NULL DEFAULT now(),
    enabled      boolean     NOT NULL DEFAULT false,
    required     boolean     NOT NULL DEFAULT false,
    deleted_at   timestamptz,
    UNIQUE (name, revision)
);

CREATE INDEX IF NOT EXISTS skills_enabled_idx ON skills (name) WHERE enabled AND deleted_at IS NULL;

-- The skills a key may load, like allowed_tools: NULL is every enabled skill,
-- and an empty array is refused here as well as in the service.
ALTER TABLE api_keys
    ADD COLUMN allowed_skills text[] CHECK (allowed_skills IS NULL OR cardinality(allowed_skills) BETWEEN 1 AND 100);

-- +goose Down
ALTER TABLE api_keys DROP COLUMN allowed_skills;
DROP INDEX IF EXISTS skills_enabled_idx;
DROP TABLE IF EXISTS skills;
