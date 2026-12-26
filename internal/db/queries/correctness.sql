-- name: LockCorrectness :exec
-- Serialises the inserts that count against a cap (open reports per reporter
-- and in all, truth cases in all), so concurrent calls cannot all see room.
SELECT pg_advisory_xact_lock(hashtext('correctness'));

-- name: CountOpenCorrectnessReports :one
SELECT count(*) FROM correctness_reports WHERE status IN ('reported', 'verifying');

-- name: CountOpenCorrectnessReportsByReporter :one
SELECT count(*) FROM correctness_reports
WHERE reporter_user_id = @reporter_user_id AND status IN ('reported', 'verifying');

-- name: InsertCorrectnessReport :one
INSERT INTO correctness_reports (
    id, subject_kind, subject_id, claim, expected, evidence, evidence_links,
    reporter_kind, reporter, reporter_user_id, status, created_at, updated_at
) VALUES (
    @id, @subject_kind, @subject_id, @claim, @expected, @evidence, @evidence_links::text[],
    @reporter_kind, @reporter, @reporter_user_id, 'reported', @now::timestamptz, @now::timestamptz
)
RETURNING *;

-- name: GetCorrectnessReport :one
SELECT * FROM correctness_reports WHERE id = @id;

-- name: GetCorrectnessReportForUpdate :one
SELECT * FROM correctness_reports WHERE id = @id FOR UPDATE;

-- name: ListCorrectnessReports :many
-- Newest first, optionally by status and by subject.
SELECT * FROM correctness_reports
WHERE (cardinality(@statuses::text[]) = 0 OR status = ANY(@statuses::text[]))
  AND (@subject_id::text = '' OR subject_id = @subject_id::text)
ORDER BY created_at DESC, id
LIMIT @lim;

-- name: SetCorrectnessReportStatus :one
-- A manual move. Only a report still in the status the caller read moves, so
-- two concurrent moves cannot both apply.
UPDATE correctness_reports SET
    status = @status, status_note = @status_note, status_by = @status_by,
    fix_proposal_id = @fix_proposal_id, updated_at = @now::timestamptz
WHERE id = @id AND status = @from_status
RETURNING *;

-- name: ApplyCorrectnessReportResult :exec
-- What a truth case's run moved the report to; a regression is counted.
UPDATE correctness_reports SET
    status = @status,
    regressions = regressions + @regressions_added::int,
    last_regressed_at = CASE WHEN @regressions_added::int > 0 THEN @now::timestamptz ELSE last_regressed_at END,
    updated_at = @now::timestamptz
WHERE id = @id;

-- name: CountTruthCases :one
SELECT count(*) FROM truth_cases;

-- name: InsertTruthCase :one
INSERT INTO truth_cases (
    id, report_id, subject_kind, subject_id, probe, field, predicate, expected, state, pinned_by, created_at
) VALUES (
    @id, @report_id, @subject_kind, @subject_id, @probe, @field, @predicate, @expected, 'pending', @pinned_by, @now::timestamptz
)
RETURNING *;

-- name: GetTruthCase :one
SELECT * FROM truth_cases WHERE id = @id;

-- name: GetTruthCaseForUpdate :one
SELECT * FROM truth_cases WHERE id = @id FOR UPDATE;

-- name: GetTruthCaseByReport :one
SELECT * FROM truth_cases WHERE report_id = @report_id;

-- name: ListTruthCases :many
-- Oldest first, so a bounded re-check reaches the same cases every run.
SELECT * FROM truth_cases
WHERE (cardinality(@states::text[]) = 0 OR state = ANY(@states::text[]))
  AND (cardinality(@ids::uuid[]) = 0 OR id = ANY(@ids::uuid[]))
ORDER BY created_at, id
LIMIT @lim;

-- name: RecordTruthCaseRun :one
UPDATE truth_cases SET
    state = @state, last_run_at = @now::timestamptz, last_result = @last_result,
    last_observed = @last_observed, last_detail = @last_detail, history = @history,
    last_pass_at = CASE WHEN @last_result::text = 'pass' THEN @now::timestamptz ELSE last_pass_at END
WHERE id = @id
RETURNING *;

-- name: DeleteTruthCase :execrows
-- An admin unpins a case; its report keeps its status.
DELETE FROM truth_cases WHERE id = @id;

-- name: GetTruthRecheckVersion :one
SELECT version FROM truth_case_recheck_state WHERE singleton;

-- name: SetTruthRecheckVersion :exec
INSERT INTO truth_case_recheck_state (singleton, version, checked_at) VALUES (true, @version, @now::timestamptz)
ON CONFLICT (singleton) DO UPDATE SET version = EXCLUDED.version, checked_at = EXCLUDED.checked_at;
