-- +goose Up
-- The outcome of the most recent cost-collection attempt per connector. The
-- worker collects and serve answers GET /api/cost/status, so the outcome must
-- outlive the process that observed it: held in memory, a credential or
-- permission failure on the worker would read on the Cost page as "no attempt
-- recorded". account_id is '' when the connector names no account (unknown).
-- No error text is stored: the raw AWS error carries role ARNs, account ids
-- and authorization ids, and is in the worker log; the outcome classifies it.
CREATE TABLE cost_collect_status (
    connector_id text        PRIMARY KEY,
    account_id   text        NOT NULL,
    outcome      text        NOT NULL,
    fetched      integer     NOT NULL,
    attempt_at   timestamptz NOT NULL
);

-- +goose Down
DROP TABLE cost_collect_status;
