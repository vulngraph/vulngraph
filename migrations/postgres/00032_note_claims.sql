-- +goose Up
-- Declared knowledge claims: a note row gains a relation, a typed value, an
-- audience and a verify-by date, and may attach to an account or to the estate
-- (subject_id 'estate'). Existing rows are relation 'note' and read as before.
-- Claims are context only, like notes: nothing that scores or decides reads them.
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_subject_kind_check;
ALTER TABLE notes
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding', 'account', 'estate')),
    ADD COLUMN IF NOT EXISTS relation     text        NOT NULL DEFAULT 'note',
    ADD COLUMN IF NOT EXISTS value        jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS audience     text[]      NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS verify_by    timestamptz,
    ADD COLUMN IF NOT EXISTS content_hash text        NOT NULL DEFAULT '';
ALTER TABLE notes
    ADD CONSTRAINT notes_relation_check CHECK (relation IN (
        'note', 'deploys_from', 'module_source', 'accountable_team', 'reviewers',
        'runbook', 'tracker', 'escalation', 'ground_rule'));

CREATE INDEX IF NOT EXISTS notes_relation_idx ON notes (relation) WHERE relation <> 'note';

-- The latest re-check of what an asset-subject claim says against what the
-- graph shows now: fresh (the evidence agrees), contradicted (it names something
-- else), missing (the asset is gone) or unknown (not readable, or nothing to
-- compare). One row per claim, written only by the note_claim_recheck job;
-- changed_at is when the state last changed.
CREATE TABLE IF NOT EXISTS note_anchor_checks (
    note_id    uuid        PRIMARY KEY REFERENCES notes (id) ON DELETE CASCADE,
    state      text        NOT NULL CHECK (state IN ('fresh', 'contradicted', 'missing', 'unknown')),
    reason     text        NOT NULL DEFAULT '',
    checked_at timestamptz NOT NULL,
    changed_at timestamptz
);

-- +goose Down
DROP TABLE IF EXISTS note_anchor_checks;
DROP INDEX IF EXISTS notes_relation_idx;
DELETE FROM notes WHERE relation <> 'note' OR subject_kind IN ('account', 'estate');
ALTER TABLE notes
    DROP CONSTRAINT IF EXISTS notes_relation_check,
    DROP CONSTRAINT IF EXISTS notes_subject_kind_check,
    DROP COLUMN IF EXISTS content_hash,
    DROP COLUMN IF EXISTS verify_by,
    DROP COLUMN IF EXISTS audience,
    DROP COLUMN IF EXISTS value,
    DROP COLUMN IF EXISTS relation;
ALTER TABLE notes
    ADD CONSTRAINT notes_subject_kind_check CHECK (subject_kind IN ('asset', 'finding'));
