-- +goose Up
-- Notes: short free-text context a person (or an agent, unconfirmed) attaches
-- to an asset or a finding. Context only: nothing that scores, decides or
-- suppresses reads this table. Every note expires; reads skip expired rows.
CREATE TABLE notes (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_kind text        NOT NULL CHECK (subject_kind IN ('asset', 'finding')),
    subject_id   text        NOT NULL,
    body         text        NOT NULL,
    author       text        NOT NULL,
    author_kind  text        NOT NULL CHECK (author_kind IN ('person', 'agent')),
    status       text        NOT NULL CHECK (status IN ('confirmed', 'proposed')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    confirmed_by text        NOT NULL DEFAULT '',
    confirmed_at timestamptz
);

CREATE INDEX notes_subject_idx ON notes (subject_kind, subject_id);

-- +goose Down
DROP TABLE notes;
