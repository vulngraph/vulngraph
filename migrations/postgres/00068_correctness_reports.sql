-- +goose Up
-- Correctness reports and truth cases (internal/app/correctness, ADR 114).
-- A report says one of Vulngraph's answers is wrong; a confirmed report is
-- pinned as a truth case whose probe the claims lane re-runs after each deploy
-- and every 30 minutes. Reports name real account ids and hostnames, so they
-- live here, in the instance's own Postgres, and nowhere else.
CREATE TABLE IF NOT EXISTS correctness_reports (
    id                uuid PRIMARY KEY,
    subject_kind      text NOT NULL CHECK (subject_kind IN ('finding', 'asset', 'edge')),
    subject_id        text NOT NULL,
    claim             text NOT NULL,
    expected          text NOT NULL,
    evidence          text NOT NULL DEFAULT '',
    evidence_links    text[] NOT NULL DEFAULT '{}',
    reporter_kind     text NOT NULL CHECK (reporter_kind IN ('person', 'agent')),
    reporter          text NOT NULL,
    reporter_user_id  text NOT NULL,
    status            text NOT NULL CHECK (status IN (
        'reported', 'verifying', 'confirmed', 'refuted', 'fix_proposed', 'fixed_pending_deploy', 'passing')),
    status_note       text NOT NULL DEFAULT '',
    status_by         text NOT NULL DEFAULT '',
    -- The agentwork code_fix proposal (ADR 107) that fixes it, '' when none.
    fix_proposal_id   text NOT NULL DEFAULT '',
    regressions       integer NOT NULL DEFAULT 0,
    last_regressed_at timestamptz,
    created_at        timestamptz NOT NULL,
    updated_at        timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS correctness_reports_created_idx ON correctness_reports (created_at DESC);
-- list_correctness_reports by subject_id.
CREATE INDEX IF NOT EXISTS correctness_reports_subject_idx ON correctness_reports (subject_id);
-- The open-report caps count by reporter (InsertCorrectnessReport).
CREATE INDEX IF NOT EXISTS correctness_reports_open_reporter_idx ON correctness_reports (reporter_user_id)
    WHERE status IN ('reported', 'verifying');

CREATE TABLE IF NOT EXISTS truth_cases (
    id            uuid PRIMARY KEY,
    report_id     uuid NOT NULL UNIQUE REFERENCES correctness_reports (id) ON DELETE CASCADE,
    subject_kind  text NOT NULL CHECK (subject_kind IN ('finding', 'asset', 'edge')),
    subject_id    text NOT NULL,
    probe         text NOT NULL,
    field         text NOT NULL,
    predicate     text NOT NULL CHECK (predicate IN ('equals', 'not_equals', 'is_unknown', 'at_least', 'contains')),
    -- A JSON scalar: a string, a number, a boolean, or null for is_unknown.
    expected      jsonb NOT NULL,
    state         text NOT NULL CHECK (state IN ('pending', 'passing', 'regressed')),
    last_run_at   timestamptz,
    last_result   text NOT NULL DEFAULT '' CHECK (last_result IN ('', 'pass', 'fail', 'unknown')),
    last_observed text NOT NULL DEFAULT '',
    last_detail   text NOT NULL DEFAULT '',
    -- The last run that passed: a passing case whose recent runs are all
    -- unknown reads stale, with this time.
    last_pass_at  timestamptz,
    -- The last 20 runs, newest last: [{"at": ..., "result": ...}].
    history       jsonb NOT NULL DEFAULT '[]',
    pinned_by     text NOT NULL,
    created_at    timestamptz NOT NULL
);

-- ListTruthCases reads oldest first, ORDER BY created_at, id.
CREATE INDEX IF NOT EXISTS truth_cases_created_idx ON truth_cases (created_at, id);

-- The binary version the last completed re-check ran under: a boot whose
-- version differs enqueues one re-check (a deploy). One row.
CREATE TABLE IF NOT EXISTS truth_case_recheck_state (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version    text NOT NULL,
    checked_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS truth_case_recheck_state;
DROP TABLE IF EXISTS truth_cases;
DROP TABLE IF EXISTS correctness_reports;
