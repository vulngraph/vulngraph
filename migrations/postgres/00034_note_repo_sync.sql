-- +goose Up
-- Claims read from a repo's .vulngraph/context.yaml on its default branch.
-- A claim may now attach to a repo (subject_id owner/name, lower case), and a
-- row records where it came from: origin 'sync:github', origin_ref the repo
-- whose file declared it and anchor the blob SHA of that file. Author kind
-- 'sync' marks a row no person or agent wrote. source_unread_at is set while the
-- file could not be read, and the claim is not served until it is read again.
-- origin_ref_id is the repo's GitHub node id, which a delete and re-create changes, so a
-- repo that is not the one a name used to be does not inherit its claims; origin_name is
-- the name as GitHub spells it (origin_ref is lower case).
-- Context only, like every notes column.
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_subject_kind_check;
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_author_kind_check;
ALTER TABLE notes
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding', 'account', 'estate', 'repo')),
    ADD CONSTRAINT notes_author_kind_check CHECK (author_kind IN ('person', 'agent', 'sync')),
    ADD COLUMN IF NOT EXISTS origin           text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS origin_ref       text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS origin_ref_id    text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS origin_name      text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS anchor           text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_unread_at timestamptz;
ALTER TABLE notes
    ADD CONSTRAINT notes_origin_check CHECK (origin IN ('', 'sync:github')),
    ADD CONSTRAINT notes_origin_ref_check CHECK ((origin = '') = (origin_ref = '')),
    ADD CONSTRAINT notes_sync_author_check CHECK ((origin = '') = (author_kind <> 'sync'));

CREATE INDEX IF NOT EXISTS notes_origin_ref_idx ON notes (origin_ref) WHERE origin <> '';

-- A person deleted a claim a repo's file declares. The sync does not put that value
-- back while the file still has it at the blob it was deleted at; at another blob it
-- comes back as a lead for review, never as an answer.
CREATE TABLE IF NOT EXISTS note_sync_tombstones (
    origin_ref    text        NOT NULL,
    origin_ref_id text        NOT NULL,
    sync_key      text        NOT NULL,
    anchor        text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (origin_ref, sync_key)
);

-- Repos an admin told the sync to stop reading: their claims are retired and not derived again.
CREATE TABLE IF NOT EXISTS note_sync_ignored (
    origin_ref text        PRIMARY KEY,
    set_by     text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS note_sync_ignored;
DROP TABLE IF EXISTS note_sync_tombstones;
DROP INDEX IF EXISTS notes_origin_ref_idx;
DELETE FROM notes WHERE origin <> '' OR subject_kind = 'repo' OR author_kind = 'sync';
ALTER TABLE notes
    DROP CONSTRAINT IF EXISTS notes_sync_author_check,
    DROP CONSTRAINT IF EXISTS notes_origin_ref_check,
    DROP CONSTRAINT IF EXISTS notes_origin_check,
    DROP CONSTRAINT IF EXISTS notes_author_kind_check,
    DROP CONSTRAINT IF EXISTS notes_subject_kind_check,
    DROP COLUMN IF EXISTS source_unread_at,
    DROP COLUMN IF EXISTS anchor,
    DROP COLUMN IF EXISTS origin_name,
    DROP COLUMN IF EXISTS origin_ref_id,
    DROP COLUMN IF EXISTS origin_ref,
    DROP COLUMN IF EXISTS origin;
ALTER TABLE notes
    ADD CONSTRAINT notes_author_kind_check CHECK (author_kind IN ('person', 'agent')),
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding', 'account', 'estate'));
