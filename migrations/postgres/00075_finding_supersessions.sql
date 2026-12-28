-- +goose Up
-- A finding re-keyed under a new id (a package whose distro release joined its
-- purl, ADR 057) is superseded by the finding raised for the same check on
-- the release-scoped id. One row per (old, new) pair: a node shared by two
-- releases splits into two. The row is written in the same transaction that
-- copies the old finding's human state (suppression, verdict, notes and
-- claims, alert state, code-fix links, reasoning) to the new one, so its
-- presence is what makes the copy run once.
CREATE TABLE finding_supersessions (
    old_id     text        NOT NULL CHECK (old_id <> ''),
    new_id     text        NOT NULL CHECK (new_id <> '' AND new_id <> old_id),
    reason     text        NOT NULL CHECK (reason IN ('rekeyed')),
    carried_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (old_id, new_id)
);

CREATE INDEX finding_supersessions_new_idx ON finding_supersessions (new_id);

-- +goose Down
DROP TABLE finding_supersessions;
