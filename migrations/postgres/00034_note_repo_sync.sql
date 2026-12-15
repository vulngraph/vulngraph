-- +goose Up
-- Claims read from a repo's .vulngraph/context.yaml on its default branch.
-- A claim may now attach to a repo (subject_id owner/name, lower case), and a
-- row records where it came from: origin 'sync:github', origin_ref the repo
-- whose file declared it and anchor the blob SHA of that file. Author kind
-- 'sync' marks a row no person or agent wrote. source_unread_at is set while the
-- file could not be read, and the claim is not served until it is read again.
-- Context only, like every notes column.
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_subject_kind_check;
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_author_kind_check;
ALTER TABLE notes
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding', 'account', 'estate', 'repo')),
    ADD CONSTRAINT notes_author_kind_check CHECK (author_kind IN ('person', 'agent', 'sync')),
    ADD COLUMN IF NOT EXISTS origin           text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS origin_ref       text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS anchor           text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_unread_at timestamptz;
ALTER TABLE notes
    ADD CONSTRAINT notes_origin_check CHECK (origin IN ('', 'sync:github')),
    ADD CONSTRAINT notes_origin_ref_check CHECK ((origin = '') = (origin_ref = '')),
    ADD CONSTRAINT notes_sync_author_check CHECK ((origin = '') = (author_kind <> 'sync'));

CREATE INDEX IF NOT EXISTS notes_origin_ref_idx ON notes (origin_ref) WHERE origin <> '';

-- +goose Down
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
    DROP COLUMN IF EXISTS origin_ref,
    DROP COLUMN IF EXISTS origin;
ALTER TABLE notes
    ADD CONSTRAINT notes_author_kind_check CHECK (author_kind IN ('person', 'agent')),
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding', 'account', 'estate'));
