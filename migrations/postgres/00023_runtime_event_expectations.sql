-- +goose Up
-- Runtime event expectations: a person's judgement that one runtime rule on one
-- workload is expected ("the deploy job opens a shell on release days"). Context
-- only: events keep being stored and shown, and nothing that scores or decides
-- reads this table. Every mark expires; an agent's mark stays proposed until a
-- person confirms it. revision is replaced by every write, so a person's confirm
-- or clear names the exact mark they read and fails if it changed since.
CREATE TABLE runtime_event_expectations (
    asset_id     text        NOT NULL,
    source       text        NOT NULL CHECK (source IN ('falco', 'tetragon')),
    rule         text        NOT NULL,
    reason       text        NOT NULL,
    set_by       text        NOT NULL,
    author_kind  text        NOT NULL CHECK (author_kind IN ('person', 'agent')),
    status       text        NOT NULL CHECK (status IN ('confirmed', 'proposed')),
    set_at       timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    confirmed_by text        NOT NULL DEFAULT '',
    confirmed_at timestamptz,
    revision     uuid        NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (asset_id, source, rule)
);

-- +goose Down
DROP TABLE runtime_event_expectations;
