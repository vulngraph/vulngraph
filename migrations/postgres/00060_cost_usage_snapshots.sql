-- +goose Up
-- Daily cost and usage quantity per linked account and usage type, for the
-- usage families the security spend rules read (EC2 instance usage, Amazon
-- Bedrock). The region and instance type are parsed from usage_type when the
-- rules run, not stored, so a region code added to the parser later applies to
-- rows already collected. Kept 90 days, like cost_snapshots.
CREATE TABLE cost_usage_snapshots (
    connector_id text          NOT NULL,
    account_id   text          NOT NULL,
    family       text          NOT NULL,
    usage_type   text          NOT NULL,
    cost_usd     numeric(14,4) NOT NULL,
    usage_qty    numeric(20,4) NOT NULL,
    period_date  date          NOT NULL,
    collected_at timestamptz   NOT NULL DEFAULT now(),
    PRIMARY KEY (connector_id, account_id, family, usage_type, period_date)
);

CREATE INDEX cost_usage_snapshots_period ON cost_usage_snapshots (period_date);

-- The outcome of each connector's latest usage query, apart from the service
-- query's (cost_collect_status): the service query can succeed while this one
-- fails, and the rules must then read that connector as unknown, not clean.
-- window_start and window_end are the days the last answered query covered;
-- NULL when the query has not answered.
CREATE TABLE cost_usage_status (
    connector_id uuid        PRIMARY KEY REFERENCES connectors (id) ON DELETE CASCADE,
    outcome      text        NOT NULL,
    attempt_at   timestamptz NOT NULL,
    window_start date,
    window_end   date
);

-- +goose Down
DROP TABLE cost_usage_status;
DROP TABLE cost_usage_snapshots;
