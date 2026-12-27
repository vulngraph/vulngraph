package jobs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/ratebudget"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// scopeJobs is the part of the River client a split sync uses: its unit jobs
// are inserted, and its coordinator woken, in the transaction that records
// why (CLAUDE.md, Jobs). *river.Client[pgx.Tx] implements it.
type scopeJobs interface {
	InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
	JobRetryTx(ctx context.Context, tx pgx.Tx, id int64) (*rivertype.JobRow, error)
	JobGet(ctx context.Context, id int64) (*rivertype.JobRow, error)
	JobCancel(ctx context.Context, id int64) (*rivertype.JobRow, error)
}

// scopeRunRepo keeps split sync runs in sync_scope_runs and sync_scope_units.
type scopeRunRepo struct{ pool *pgxpool.Pool }

// scopeRunsFor is the store over pool; nil without one, which leaves every
// sync in one job.
func scopeRunsFor(pool *pgxpool.Pool) scopeRunStore {
	if pool == nil {
		return nil
	}
	return scopeRunRepo{pool: pool}
}

// rateBudgetFor is the process's shared rate budget over pool (ADR 117); nil
// without one, which draws on none.
func rateBudgetFor(pool *pgxpool.Pool) collect.RateBudget {
	if pool == nil {
		return nil
	}
	return ratebudget.New(ratebudget.NewPGStore(pool))
}

func runFromRow(r sqlcgen.SyncScopeRun) *scopeRun {
	return &scopeRun{ID: r.RunID, ConnectorID: r.ConnectorID, StartedAt: r.StartedAt, Deadline: r.Deadline, FanOut: int(r.FanOut)}
}

func (r scopeRunRepo) OpenRun(ctx context.Context, connectorID string) (*scopeRun, error) {
	row, err := sqlcgen.New(r.pool).GetConnectorScopeRun(ctx, connectorID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scopeRuns.OpenRun: %w", err)
	}
	return runFromRow(row), nil
}

func (r scopeRunRepo) Run(ctx context.Context, runID int64) (*scopeRun, error) {
	row, err := sqlcgen.New(r.pool).GetScopeRun(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scopeRuns.Run: %w", err)
	}
	return runFromRow(row), nil
}

// StartRun records run and its units and queues the first run.FanOut of
// them, in one transaction: a run exists with its first jobs or not at all.
func (r scopeRunRepo) StartRun(ctx context.Context, run scopeRun, units [][]string, jobs scopeJobs) error {
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if err := q.CreateScopeRun(ctx, sqlcgen.CreateScopeRunParams{
			RunID: run.ID, ConnectorID: run.ConnectorID, StartedAt: run.StartedAt, Deadline: run.Deadline, FanOut: int32(run.FanOut),
		}); err != nil {
			return fmt.Errorf("create run: %w", err)
		}
		for i, scopes := range units {
			if err := q.CreateScopeUnit(ctx, sqlcgen.CreateScopeUnitParams{RunID: run.ID, Position: int32(i), Scopes: scopes}); err != nil {
				return fmt.Errorf("create unit %d: %w", i, err)
			}
		}
		return queueUnits(ctx, tx, jobs, run, run.FanOut)
	})
	if err != nil {
		return fmt.Errorf("scopeRuns.StartRun: %w", err)
	}
	return nil
}

// queueUnits takes up to n pending units of run and inserts their jobs.
func queueUnits(ctx context.Context, tx pgx.Tx, jobs scopeJobs, run scopeRun, n int) error {
	if n <= 0 {
		return nil
	}
	q := sqlcgen.New(tx)
	queued, err := q.QueueScopeUnits(ctx, sqlcgen.QueueScopeUnitsParams{RunID: run.ID, N: int32(n)})
	if err != nil {
		return fmt.Errorf("queue units: %w", err)
	}
	if len(queued) == 0 {
		return nil
	}
	params := make([]river.InsertManyParams, len(queued))
	for i, u := range queued {
		params[i] = river.InsertManyParams{Args: SyncScopeArgs{RunID: run.ID, Position: int(u.Position), ConnectorID: run.ConnectorID}}
	}
	inserted, err := jobs.InsertManyTx(ctx, tx, params)
	if err != nil {
		return fmt.Errorf("insert unit jobs: %w", err)
	}
	for i, res := range inserted {
		if err := q.SetScopeUnitJob(ctx, sqlcgen.SetScopeUnitJobParams{
			RunID: run.ID, Position: queued[i].Position, JobID: pgtype.Int8{Int64: res.Job.ID, Valid: true},
		}); err != nil {
			return fmt.Errorf("record unit job: %w", err)
		}
	}
	return nil
}

func (r scopeRunRepo) Units(ctx context.Context, runID int64) ([]scopeUnit, error) {
	rows, err := sqlcgen.New(r.pool).ListScopeUnits(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("scopeRuns.Units: %w", err)
	}
	out := make([]scopeUnit, len(rows))
	for i, row := range rows {
		out[i] = scopeUnit{Position: int(row.Position), Scopes: row.Scopes, State: unitState(row.State), Error: row.Error}
		if row.JobID.Valid {
			out[i].JobID = row.JobID.Int64
		}
		if row.LeaseUntil.Valid {
			out[i].LeaseUntil = row.LeaseUntil.Time
		}
	}
	return out, nil
}

func (r scopeRunRepo) Parts(ctx context.Context, runID int64) (map[int][]byte, error) {
	rows, err := sqlcgen.New(r.pool).ListScopeParts(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("scopeRuns.Parts: %w", err)
	}
	out := make(map[int][]byte, len(rows))
	for _, row := range rows {
		b, err := gunzip(row.Part)
		if err != nil {
			return nil, fmt.Errorf("scopeRuns.Parts: unit %d: %w", row.Position, err)
		}
		out[int(row.Position)] = b
	}
	return out, nil
}

func (r scopeRunRepo) Lease(ctx context.Context, runID int64, position int, token string, until, now time.Time) ([]string, bool, error) {
	scopes, err := sqlcgen.New(r.pool).LeaseScopeUnit(ctx, sqlcgen.LeaseScopeUnitParams{
		RunID: runID, Position: int32(position), Token: token, Until: pgtype.Timestamptz{Time: until, Valid: true},
		Now: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("scopeRuns.Lease: %w", err)
	}
	return scopes, true, nil
}

func (r scopeRunRepo) Release(ctx context.Context, runID int64, position int, token, failure string) error {
	if err := sqlcgen.New(r.pool).ReleaseScopeUnit(ctx, sqlcgen.ReleaseScopeUnitParams{Error: failure, RunID: runID, Position: int32(position), Token: token}); err != nil {
		return fmt.Errorf("scopeRuns.Release: %w", err)
	}
	return nil
}

// Finish records a unit's outcome for the job holding its lease, queues the
// run's next pending unit in its place, and wakes the coordinator when no
// unit is left to report, all in one transaction. The run's row is locked
// first, so of two units finishing at once the second sees the first.
func (r scopeRunRepo) Finish(ctx context.Context, runID int64, position int, token string, out unitOutcome, jobs scopeJobs) (bool, error) {
	var recorded bool
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		row, err := q.LockScopeRun(ctx, runID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // the run was finalized or abandoned: nothing reads this unit any more
		}
		if err != nil {
			return fmt.Errorf("lock run: %w", err)
		}
		var part []byte
		if out.State == unitDone {
			if part, err = gzipBytes(out.Part); err != nil {
				return err
			}
		}
		n, err := q.FinishScopeUnit(ctx, sqlcgen.FinishScopeUnitParams{
			State: string(out.State), Part: part, Error: out.Error,
			FinishedAt: pgtype.Timestamptz{Time: out.At, Valid: true},
			RunID:      runID, Position: int32(position), Token: token,
		})
		if err != nil {
			return fmt.Errorf("finish unit: %w", err)
		}
		if n == 0 {
			return nil // the lease ran out and another job took the unit over
		}
		recorded = true
		return advanceRun(ctx, tx, jobs, *runFromRow(row))
	})
	if err != nil {
		return false, fmt.Errorf("scopeRuns.Finish: %w", err)
	}
	return recorded, nil
}

// advanceRun tops the run's unit jobs up to its fan-out and, once no unit is
// left to report, wakes its coordinator.
func advanceRun(ctx context.Context, tx pgx.Tx, jobs scopeJobs, run scopeRun) error {
	units, err := sqlcgen.New(tx).ListScopeUnits(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("list units: %w", err)
	}
	active, pending := 0, 0
	for _, u := range units {
		switch unitState(u.State) {
		case unitQueued, unitRunning:
			active++
		case unitPending:
			pending++
		}
	}
	if pending > 0 {
		return queueUnits(ctx, tx, jobs, run, run.FanOut-active)
	}
	if active == 0 {
		return wakeCoordinator(ctx, tx, jobs, run.ID)
	}
	return nil
}

// wakeCoordinator makes the run's waiting coordinator available now. Only a
// waiting one: JobRetry would revive a coordinator that completed, was
// cancelled by an operator or discarded, and re-run its write phase.
func wakeCoordinator(ctx context.Context, tx pgx.Tx, jobs scopeJobs, id int64) error {
	job, err := jobs.JobGet(ctx, id)
	if errors.Is(err, river.ErrNotFound) {
		return nil
	}
	if err != nil {
		// Not worth losing the unit's outcome over: the poll looks again.
		log.FromContext(ctx).Debug().Err(err).Int64("job_id", id).Msg("sync: coordinator not woken")
		return nil
	}
	switch job.State {
	case rivertype.JobStateScheduled, rivertype.JobStateRetryable, rivertype.JobStateAvailable:
	default:
		return nil
	}
	if _, err := jobs.JobRetryTx(ctx, tx, id); err != nil && !errors.Is(err, river.ErrNotFound) {
		return fmt.Errorf("wake coordinator: %w", err)
	}
	return nil
}

// FailUnits fails the units whose jobs ended without reporting and tops the
// run up in their place.
func (r scopeRunRepo) FailUnits(ctx context.Context, run scopeRun, failed map[int]string, now time.Time, jobs scopeJobs) error {
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, err := q.LockScopeRun(ctx, run.ID); err != nil {
			return fmt.Errorf("lock run: %w", err)
		}
		for pos, reason := range failed {
			if _, err := q.FailScopeUnit(ctx, sqlcgen.FailScopeUnitParams{
				Error: reason, FinishedAt: pgtype.Timestamptz{Time: now, Valid: true}, RunID: run.ID, Position: int32(pos),
			}); err != nil {
				return fmt.Errorf("fail unit %d: %w", pos, err)
			}
		}
		return advanceRun(ctx, tx, jobs, run)
	})
	if err != nil {
		return fmt.Errorf("scopeRuns.FailUnits: %w", err)
	}
	return nil
}

func (r scopeRunRepo) CloseRun(ctx context.Context, runID int64) error {
	if err := sqlcgen.New(r.pool).DeleteScopeRun(ctx, runID); err != nil {
		return fmt.Errorf("scopeRuns.CloseRun: %w", err)
	}
	return nil
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	return buf.Bytes(), nil
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	return out, nil
}
