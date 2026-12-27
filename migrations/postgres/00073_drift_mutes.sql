-- +goose Up
-- Mute rules of the Drift view. A rule hides matching inventory changes from
-- that view only: findings, scores, alerts and the estate overview never read
-- this table, and the view counts what each rule hides. '' in kind, provider,
-- account_id or region matches any value. At most one name field is set: name
-- is an exact asset name, name_mask a row's generated-character mask
-- (asset.NameMask, matched by equality, never as a glob), name_glob a glob a
-- person typed. Every rule expires (at most 365 days out); expired rules are
-- deleted.
CREATE TABLE drift_mutes (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text        NOT NULL DEFAULT '',
    asset_type   text        NOT NULL,
    provider     text        NOT NULL DEFAULT '',
    account_id   text        NOT NULL DEFAULT '',
    region       text        NOT NULL DEFAULT '',
    name         text        NOT NULL DEFAULT '',
    name_mask    text        NOT NULL DEFAULT '',
    name_glob    text        NOT NULL DEFAULT '',
    reason       text        NOT NULL DEFAULT '',
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);

-- +goose Down
DROP TABLE drift_mutes;
