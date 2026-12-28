-- +goose Up
-- A finding re-keyed under a new id (a package whose distro release joined its
-- purl, ADR 057) is superseded by the finding raised for the same check on
-- the release-scoped id. One row per (old, new) pair: a node shared by two
-- releases splits into two. Each owning domain copies its human state for the
-- pair first (suppression, verdict, notes and claims, alert state, reasoning,
-- code-fix links; every copy idempotent), and the pair is recorded last, so a
-- recorded pair is one whose state was carried in full.
CREATE TABLE finding_supersessions (
    old_id     text        NOT NULL CHECK (old_id <> ''),
    new_id     text        NOT NULL CHECK (new_id <> '' AND new_id <> old_id),
    reason     text        NOT NULL CHECK (reason IN ('rekeyed')),
    -- The old finding's first detection: the new one's age, SLA and sort
    -- order continue from it (seeded on every record of the new finding).
    old_first_seen timestamptz NOT NULL,
    carried_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (old_id, new_id)
);

CREATE INDEX finding_supersessions_new_idx ON finding_supersessions (new_id);

-- A re-keyed finding whose predecessor was looked for and was never recorded
-- (a package first seen after the re-key): nothing to carry, so its producer
-- never looks again.
CREATE TABLE finding_supersession_checks (
    new_id     text        PRIMARY KEY CHECK (new_id <> ''),
    checked_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE finding_supersession_checks;
DROP TABLE finding_supersessions;
