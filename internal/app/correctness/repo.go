package correctness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo implements Repo on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// inTx runs fn in one transaction under the correctness lock, so the caps it
// counts against hold under concurrent calls.
func (r *PGRepo) inTx(ctx context.Context, op string, fn func(q *sqlcgen.Queries) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%s: begin: %w", op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit
	q := r.q.WithTx(tx)
	if err := q.LockCorrectness(ctx); err != nil {
		return fmt.Errorf("%s: lock: %w", op, err)
	}
	if err := fn(q); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%s: commit: %w", op, err)
	}
	return nil
}

// InsertReport stores a new report unless its reporter already has
// maxPerReporter open reports, or maxOpen are open in all (ErrTooMany).
func (r *PGRepo) InsertReport(ctx context.Context, rep Report, now time.Time, maxPerReporter, maxOpen int) (Report, error) {
	var out Report
	err := r.inTx(ctx, "InsertReport", func(q *sqlcgen.Queries) error {
		mine, err := q.CountOpenCorrectnessReportsByReporter(ctx, rep.ReporterUserID)
		if err != nil {
			return fmt.Errorf("InsertReport: count: %w", err)
		}
		if mine >= int64(maxPerReporter) {
			return fmt.Errorf("%w: you have %d open reports; wait until some are verified", ErrTooMany, mine)
		}
		all, err := q.CountOpenCorrectnessReports(ctx)
		if err != nil {
			return fmt.Errorf("InsertReport: count: %w", err)
		}
		if all >= int64(maxOpen) {
			return fmt.Errorf("%w: %d reports are open", ErrTooMany, all)
		}
		links := rep.Links
		if links == nil {
			links = []string{}
		}
		row, err := q.InsertCorrectnessReport(ctx, sqlcgen.InsertCorrectnessReportParams{
			ID: rep.ID, SubjectKind: rep.SubjectKind, SubjectID: rep.SubjectID, Claim: rep.Claim, Expected: rep.Expected,
			Evidence: rep.Evidence, EvidenceLinks: links, ReporterKind: rep.ReporterKind, Reporter: rep.Reporter,
			ReporterUserID: rep.ReporterUserID, Now: now,
		})
		if err != nil {
			return fmt.Errorf("InsertReport: %w", err)
		}
		out = toReport(row)
		return nil
	})
	return out, err
}

func (r *PGRepo) GetReport(ctx context.Context, id string) (Report, error) {
	row, err := r.q.GetCorrectnessReport(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Report{}, fmt.Errorf("GetReport: %w", ErrNotFound)
	}
	if err != nil {
		return Report{}, fmt.Errorf("GetReport: %w", err)
	}
	return toReport(row), nil
}

func (r *PGRepo) ListReports(ctx context.Context, f ReportFilter) ([]Report, error) {
	statuses := f.Statuses
	if statuses == nil {
		statuses = []string{}
	}
	rows, err := r.q.ListCorrectnessReports(ctx, sqlcgen.ListCorrectnessReportsParams{
		Statuses: statuses, SubjectID: f.SubjectID, Lim: int32(f.Limit), // #nosec G115 -- bounded by MaxListLimit+1
	})
	if err != nil {
		return nil, fmt.Errorf("ListReports: %w", err)
	}
	out := make([]Report, len(rows))
	for i, row := range rows {
		out[i] = toReport(row)
	}
	return out, nil
}

// MoveReport applies a manual move, unless the report left m.From meanwhile
// (ErrWrongState).
func (r *PGRepo) MoveReport(ctx context.Context, m Move, now time.Time) (Report, error) {
	row, err := r.q.SetCorrectnessReportStatus(ctx, sqlcgen.SetCorrectnessReportStatusParams{
		ID: m.ID, FromStatus: m.From, Status: m.To, StatusNote: m.Note, StatusBy: m.By, FixProposalID: m.FixProposalID, Now: now,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Report{}, fmt.Errorf("MoveReport: %w: the report changed meanwhile; read it again", ErrWrongState)
	}
	if err != nil {
		return Report{}, fmt.Errorf("MoveReport: %w", err)
	}
	return toReport(row), nil
}

// InsertCase pins a report: the report must still be pinnable, have no case
// yet (ErrWrongState), and the cases must number fewer than maxCases
// (ErrTooMany).
func (r *PGRepo) InsertCase(ctx context.Context, c TruthCase, now time.Time, maxCases int) (TruthCase, error) {
	expected, err := json.Marshal(c.Expected)
	if err != nil {
		return TruthCase{}, fmt.Errorf("InsertCase: encode expected: %w", err)
	}
	var out TruthCase
	err = r.inTx(ctx, "InsertCase", func(q *sqlcgen.Queries) error {
		rep, err := q.GetCorrectnessReportForUpdate(ctx, c.ReportID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("InsertCase: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("InsertCase: report: %w", err)
		}
		if !Pinnable(rep.Status) {
			return fmt.Errorf("%w: only a confirmed report is pinned, and this one is %s", ErrWrongState, rep.Status)
		}
		n, err := q.CountTruthCases(ctx)
		if err != nil {
			return fmt.Errorf("InsertCase: count: %w", err)
		}
		if n >= int64(maxCases) {
			return fmt.Errorf("%w: %d truth cases are pinned", ErrTooMany, n)
		}
		row, err := q.InsertTruthCase(ctx, sqlcgen.InsertTruthCaseParams{
			ID: c.ID, ReportID: c.ReportID, SubjectKind: c.SubjectKind, SubjectID: c.SubjectID, Probe: c.Probe,
			Field: c.Field, Predicate: c.Predicate, Expected: expected, PinnedBy: c.PinnedBy, Now: now,
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: this report already has a truth case", ErrWrongState)
		}
		if err != nil {
			return fmt.Errorf("InsertCase: %w", err)
		}
		out, err = toCase(row)
		return err
	})
	return out, err
}

func (r *PGRepo) CaseForReport(ctx context.Context, reportID string) (TruthCase, error) {
	row, err := r.q.GetTruthCaseByReport(ctx, reportID)
	if errors.Is(err, pgx.ErrNoRows) {
		return TruthCase{}, fmt.Errorf("CaseForReport: %w", ErrNotFound)
	}
	if err != nil {
		return TruthCase{}, fmt.Errorf("CaseForReport: %w", err)
	}
	return toCase(row)
}

func (r *PGRepo) ListCases(ctx context.Context, f CaseFilter) ([]TruthCase, error) {
	states, ids := f.States, f.IDs
	if states == nil {
		states = []string{}
	}
	if ids == nil {
		ids = []string{}
	}
	rows, err := r.q.ListTruthCases(ctx, sqlcgen.ListTruthCasesParams{
		States: states, Ids: ids, Lim: int32(f.Limit), // #nosec G115 -- bounded by MaxTruthCases
	})
	if err != nil {
		return nil, fmt.Errorf("ListCases: %w", err)
	}
	out := make([]TruthCase, 0, len(rows))
	for _, row := range rows {
		c, err := toCase(row)
		if err != nil {
			return nil, fmt.Errorf("ListCases: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}

// RecordRun stores one run of a case and what it does to the case and its
// report (NextAfterRun), in one transaction. It reports whether the run was a
// regression.
func (r *PGRepo) RecordRun(ctx context.Context, caseID string, o Outcome, now time.Time) (TruthCase, bool, error) {
	var out TruthCase
	var regressed bool
	err := r.inTx(ctx, "RecordRun", func(q *sqlcgen.Queries) error {
		row, err := q.GetTruthCaseForUpdate(ctx, caseID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("RecordRun: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("RecordRun: case: %w", err)
		}
		prev, err := toCase(row)
		if err != nil {
			return fmt.Errorf("RecordRun: %w", err)
		}
		rep, err := q.GetCorrectnessReportForUpdate(ctx, prev.ReportID)
		if err != nil {
			return fmt.Errorf("RecordRun: report: %w", err)
		}
		nextCase, nextReport, reg := NextAfterRun(prev.State, rep.Status, o.Result)
		history, err := json.Marshal(AppendRun(prev.History, Run{At: now.UTC(), Result: o.Result}))
		if err != nil {
			return fmt.Errorf("RecordRun: encode history: %w", err)
		}
		saved, err := q.RecordTruthCaseRun(ctx, sqlcgen.RecordTruthCaseRunParams{
			ID: caseID, State: nextCase, LastResult: o.Result, LastObserved: o.Observed, LastDetail: o.Detail,
			History: history, Now: now,
		})
		if err != nil {
			return fmt.Errorf("RecordRun: %w", err)
		}
		if nextReport != rep.Status || reg {
			added := int32(0)
			if reg {
				added = 1
			}
			if err := q.ApplyCorrectnessReportResult(ctx, sqlcgen.ApplyCorrectnessReportResultParams{
				ID: rep.ID, Status: nextReport, RegressionsAdded: added, Now: now,
			}); err != nil {
				return fmt.Errorf("RecordRun: report: %w", err)
			}
		}
		regressed = reg
		out, err = toCase(saved)
		return err
	})
	return out, regressed, err
}

// DeleteCase removes a truth case (ErrNotFound when there is none).
func (r *PGRepo) DeleteCase(ctx context.Context, id string) error {
	n, err := r.q.DeleteTruthCase(ctx, id)
	if err != nil {
		return fmt.Errorf("DeleteCase: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("DeleteCase: %w", ErrNotFound)
	}
	return nil
}

func (r *PGRepo) CheckedVersion(ctx context.Context) (string, error) {
	v, err := r.q.GetTruthRecheckVersion(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("CheckedVersion: %w", err)
	}
	return v, nil
}

func (r *PGRepo) MarkVersionChecked(ctx context.Context, version string, now time.Time) error {
	if err := r.q.SetTruthRecheckVersion(ctx, sqlcgen.SetTruthRecheckVersionParams{Version: version, Now: now}); err != nil {
		return fmt.Errorf("MarkVersionChecked: %w", err)
	}
	return nil
}

func optTime(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time
}

func toReport(row sqlcgen.CorrectnessReport) Report {
	return Report{
		ID: row.ID, SubjectKind: row.SubjectKind, SubjectID: row.SubjectID, Claim: row.Claim, Expected: row.Expected,
		Evidence: row.Evidence, Links: row.EvidenceLinks, ReporterKind: row.ReporterKind, Reporter: row.Reporter,
		ReporterUserID: row.ReporterUserID, Status: row.Status, StatusNote: row.StatusNote, StatusBy: row.StatusBy,
		FixProposalID: row.FixProposalID, Regressions: int(row.Regressions), LastRegressedAt: optTime(row.LastRegressedAt),
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
}

func toCase(row sqlcgen.TruthCase) (TruthCase, error) {
	c := TruthCase{
		ID: row.ID, ReportID: row.ReportID, SubjectKind: row.SubjectKind, SubjectID: row.SubjectID, Probe: row.Probe,
		Field: row.Field, Predicate: row.Predicate, State: row.State, LastRunAt: optTime(row.LastRunAt),
		LastResult: row.LastResult, LastObserved: row.LastObserved, LastDetail: row.LastDetail, LastPassAt: optTime(row.LastPassAt),
		PinnedBy: row.PinnedBy, CreatedAt: row.CreatedAt,
	}
	if err := json.Unmarshal(row.Expected, &c.Expected); err != nil {
		return TruthCase{}, fmt.Errorf("truth case %s: decode expected: %w", row.ID, err)
	}
	if err := json.Unmarshal(row.History, &c.History); err != nil {
		return TruthCase{}, fmt.Errorf("truth case %s: decode history: %w", row.ID, err)
	}
	return c, nil
}
