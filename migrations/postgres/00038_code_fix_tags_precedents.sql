-- +goose Up
-- Tagged work and precedents (ADR 108). A tag is an opaque token an admin agent
-- puts in its branch name and pull request body so Vulngraph can recognise the
-- pull request without a manual link; it grants nothing, because a found pull
-- request goes through the same checks as link_pull_request. A precedent is
-- how an earlier finding of the same check was fixed, kept as a lead.

CREATE TABLE code_fix_tags (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    token             text        NOT NULL UNIQUE,
    branch            text        NOT NULL,
    finding_id        text        NOT NULL,
    repo              text        NOT NULL,
    path              text        NOT NULL,
    -- The code_fix proposal the tag was issued for, when the plan needed one.
    proposal_id       uuid        REFERENCES agent_proposals (id),
    -- The credential the tag was issued to, and the admin behind it as they stood.
    agent             text        NOT NULL,
    issued_by_user_id text        NOT NULL,
    issuer_authority  bigint      NOT NULL,
    created_at        timestamptz NOT NULL,
    expires_at        timestamptz NOT NULL,
    consumed_at       timestamptz,
    last_scanned_at   timestamptz,
    last_refused_at   timestamptz
);

CREATE INDEX code_fix_tags_open_idx ON code_fix_tags (last_scanned_at NULLS FIRST, created_at)
    WHERE consumed_at IS NULL;
CREATE INDEX code_fix_tags_finding_idx ON code_fix_tags (finding_id);

ALTER TABLE code_fix_links
    ADD COLUMN files          text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN files_complete boolean NOT NULL DEFAULT false;

-- One row per fixed finding: the strongest way it was fixed (pr, then executor,
-- then out_of_band). check_id is the key a later plan looks the lead up by.
CREATE TABLE code_fix_precedents (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id  text        NOT NULL UNIQUE,
    check_id    text        NOT NULL,
    channel     text        NOT NULL CHECK (channel IN ('pr', 'executor', 'out_of_band')),
    asset_id    text        NOT NULL,
    account_id  text        NOT NULL DEFAULT '',
    repo        text        NOT NULL DEFAULT '',
    path        text        NOT NULL DEFAULT '',
    pr_url      text        NOT NULL DEFAULT '',
    files       text[]      NOT NULL DEFAULT '{}',
    action      text        NOT NULL DEFAULT '',
    fixed_at    timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE INDEX code_fix_precedents_check_idx ON code_fix_precedents (check_id, fixed_at DESC);

-- +goose Down
DROP TABLE code_fix_precedents;
ALTER TABLE code_fix_links DROP COLUMN files_complete, DROP COLUMN files;
DROP TABLE code_fix_tags;
