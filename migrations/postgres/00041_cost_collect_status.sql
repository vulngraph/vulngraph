-- +goose Up
-- The outcome of the most recent cost-collection attempt per connector. The
-- worker collects and serve answers GET /api/cost/status, so the outcome must
-- outlive the process that observed it: held in memory, a credential or
-- permission failure on the worker would read on the Cost page as "no attempt
-- recorded". account_id is '' when the connector names no account (unknown).
-- attempt_at is NULL for a connector never attempted (outcome not_attempted);
-- a not_attempted row keeps the time of the last real attempt, which orders
-- the next run. No error text is stored: the raw AWS error carries role ARNs,
-- account ids and authorization ids, and is in the worker log; the outcome
-- classifies it.
CREATE TABLE cost_collect_status (
    connector_id uuid        PRIMARY KEY REFERENCES connectors (id) ON DELETE CASCADE,
    account_id   text        NOT NULL,
    outcome      text        NOT NULL,
    fetched      integer     NOT NULL,
    attempt_at   timestamptz
);

-- Whether the worker's cost collection is switched on, as of its last run
-- (COST_COLLECT_DISABLED and OFFLINE_MODE are worker settings serve cannot
-- read). One row; no row means no run has been recorded yet.
CREATE TABLE cost_collect_run (
    id      boolean     PRIMARY KEY DEFAULT true CHECK (id),
    enabled boolean     NOT NULL,
    ran_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE cost_collect_run;
DROP TABLE cost_collect_status;
