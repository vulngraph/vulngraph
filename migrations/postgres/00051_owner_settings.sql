-- +goose Up
-- The operator's owner configuration, set in Settings → Ownership: owner tag
-- keys consulted after OWNER_TAG_KEYS and the defaults, and the owner alias
-- groups ([{"canonical": "...", "aliases": ["...", ...]}]) that name one team
-- by several labels. One row (id = 1); no row is the empty configuration.
CREATE TABLE owner_settings (
    id         smallint    PRIMARY KEY CHECK (id = 1),
    tag_keys   text[]      NOT NULL DEFAULT '{}',
    aliases    jsonb       NOT NULL DEFAULT '[]',
    updated_by text        NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE owner_settings;
