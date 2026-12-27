-- +goose Up
-- Mute rules of the Drift view. A rule hides matching inventory changes from
-- that view only: findings, scores, alerts and the estate overview never read
-- this table, and the view counts what each rule hides. '' in kind, provider,
-- account_id, region or name_pattern matches any value; name_pattern is a
-- pattern matched word by word against the asset's name (asset.PatternCovers).
-- Every rule expires (at most 365 days out).
CREATE TABLE drift_mutes (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text        NOT NULL DEFAULT '',
    asset_type   text        NOT NULL,
    provider     text        NOT NULL DEFAULT '',
    account_id   text        NOT NULL DEFAULT '',
    region       text        NOT NULL DEFAULT '',
    name_pattern text        NOT NULL DEFAULT '',
    reason       text        NOT NULL DEFAULT '',
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);

-- +goose Down
DROP TABLE drift_mutes;
