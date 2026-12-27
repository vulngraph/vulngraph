-- +goose Up
-- A connector sync split into per-scope jobs (ADR 117). One row per run,
-- keyed by the coordinating sync_connector job's id, which is the sync run
-- id every log line carries. A connector has at most one open run, so two
-- runs never interleave their reads and writes.
CREATE TABLE sync_scope_runs (
    run_id       bigint      PRIMARY KEY,
    connector_id uuid        NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
    started_at   timestamptz NOT NULL,
    deadline     timestamptz NOT NULL,
    fan_out      integer     NOT NULL CHECK (fan_out > 0)
);
CREATE UNIQUE INDEX sync_scope_runs_one_per_connector ON sync_scope_runs (connector_id);

-- One row per unit of a run: the scopes one job reads. state is pending (no
-- job yet), queued (its job was inserted in the same transaction), running
-- (a job holds the lease), done (part holds what it read) or failed (error
-- says why). A unit that never reaches done is read nowhere: the run's
-- result names its scopes unread, and nothing in them is retired.
CREATE TABLE sync_scope_units (
    run_id      bigint      NOT NULL REFERENCES sync_scope_runs (run_id) ON DELETE CASCADE,
    position    integer     NOT NULL,
    scopes      text[]      NOT NULL,
    state       text        NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'queued', 'running', 'done', 'failed')),
    job_id      bigint,
    lease_token text        NOT NULL DEFAULT '',
    lease_until timestamptz,
    error       text        NOT NULL DEFAULT '',
    part        bytea,
    finished_at timestamptz,
    PRIMARY KEY (run_id, position)
);

-- A provider rate budget shared by every sync job (ADR 117): a token bucket
-- per key ("aws/<account>/<service>/<region>", "github/<installation>/core").
-- paused_until holds every caller off after a throttle answer or until a rate
-- limit window resets. Losing a row only resets that bucket to full.
CREATE TABLE api_rate_budgets (
    key          text             PRIMARY KEY,
    tokens       double precision NOT NULL,
    refilled_at  timestamptz      NOT NULL,
    paused_until timestamptz
);

-- How many split runs in a row ended with no scope job run (a saturated sync
-- lane, a lost worker): a deferral, not a sync outcome. The connector's note
-- says so with this count; the next finished sync resets it.
ALTER TABLE connectors ADD COLUMN scope_run_deferrals integer NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE connectors DROP COLUMN scope_run_deferrals;
DROP TABLE api_rate_budgets;
DROP TABLE sync_scope_units;
DROP TABLE sync_scope_runs;
