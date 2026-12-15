-- +goose Up
-- Agent proposals and outcome verification on claims. A proposal is a claim row
-- with author_kind 'agent' and status 'proposed': it carries the evidence the
-- proposer cited, the credential that proposed it (only that credential reads it
-- back, and the owner of that credential may not accept it), and the
-- credentials that later proposed the same thing. verified_by_outcome_at is when
-- a finding on the asset was last seen fixed after a person attested the claim
-- and the claim's evidence still agreed. Context only, like every notes column.
ALTER TABLE notes
    ADD COLUMN IF NOT EXISTS evidence                 jsonb       NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS proposer_credential      text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS proposer_credential_name text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS proposer_user_id         text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS citations                text[]      NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS verified_by_outcome_at   timestamptz;

CREATE INDEX IF NOT EXISTS notes_proposals_idx ON notes (proposer_credential)
    WHERE relation <> 'note' AND status = 'proposed';

-- Where an agent asked for a fix location and found none declared: one row per
-- subject and day. credentials holds at most 8 distinct credential ids, so a
-- gap read by many agents is told from one read many times, and the row stays small.
CREATE TABLE IF NOT EXISTS knowledge_gaps (
    day          date    NOT NULL,
    subject_kind text    NOT NULL,
    subject_id   text    NOT NULL,
    account      text    NOT NULL DEFAULT '',
    lookups      integer NOT NULL DEFAULT 0,
    credentials  text[]  NOT NULL DEFAULT '{}',
    PRIMARY KEY (day, subject_kind, subject_id)
);

-- +goose Down
DROP TABLE IF EXISTS knowledge_gaps;
DROP INDEX IF EXISTS notes_proposals_idx;
DELETE FROM notes WHERE relation <> 'note' AND status = 'proposed';
ALTER TABLE notes
    DROP COLUMN IF EXISTS verified_by_outcome_at,
    DROP COLUMN IF EXISTS citations,
    DROP COLUMN IF EXISTS proposer_user_id,
    DROP COLUMN IF EXISTS proposer_credential_name,
    DROP COLUMN IF EXISTS proposer_credential,
    DROP COLUMN IF EXISTS evidence;
