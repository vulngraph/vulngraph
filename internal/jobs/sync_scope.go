package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SyncScopeArgs reads one unit of a split sync run (sync_scope_run.go).
type SyncScopeArgs struct {
	RunID    int64 `json:"run_id" river:"unique"`
	Position int   `json:"position" river:"unique"`
	// PlannedAt is when the run was planned (unix microseconds, as Postgres
	// keeps it). A retried coordinator plans again under the same run id;
	// this keeps its units' jobs from being skipped as duplicates of an
	// earlier plan's still-running ones.
	PlannedAt int64 `json:"planned_at" river:"unique"`
	// ConnectorID is for the logs and the job list; the run names it.
	ConnectorID string `json:"connector_id"`
}

func (SyncScopeArgs) Kind() string { return "sync_scope" }

// unitArgs is the job of run's unit at position.
func unitArgs(run scopeRun, position int) SyncScopeArgs {
	return SyncScopeArgs{RunID: run.ID, Position: position, PlannedAt: run.StartedAt.UnixMicro(), ConnectorID: run.ConnectorID}
}

// InsertOpts keeps unit jobs on the sync lane beside the syncs they split,
// unique per unit, and retried twice: a unit that fails on every attempt is
// recorded failed and its scopes are unread in the run.
func (SyncScopeArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queueSync,
		MaxAttempts: scopeJobAttempts,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: uniqueStates},
	}
}

const scopeJobAttempts = 3

// scopeConnectors is what a unit job reads of its connector: the connector
// itself and what its collector's config is built from (syncConfig).
type scopeConnectors interface {
	Get(ctx context.Context, id string) (connector.Connector, error)
	syncConfigSource
}

// SyncScopeWorker reads one unit's scopes and spools the Part for the run's
// coordinator. It writes nothing else: the coordinator writes the run.
type SyncScopeWorker struct {
	river.WorkerDefaults[SyncScopeArgs]
	connectors scopeConnectors
	registry   *collect.Registry
	runs       scopeRunStore
	budget     collect.RateBudget
	// jobs is the River client (riverScopeJobs); tests replace it.
	jobs func(ctx context.Context) (scopeJobs, error)
	now  func() time.Time
}

// Timeout is the unit's lease: a job rescued after it takes the unit over.
func (SyncScopeWorker) Timeout(*river.Job[SyncScopeArgs]) time.Duration { return scopeJobTimeout }

func (w *SyncScopeWorker) Work(ctx context.Context, job *river.Job[SyncScopeArgs]) error {
	ctx = log.WithSyncRun(ctx, job.Args.RunID)
	logger := log.FromContext(ctx).With().Str("connector_id", job.Args.ConnectorID).Int("unit", job.Args.Position).Logger()
	if w.runs == nil {
		return river.JobCancel(errors.New("SyncScopeWorker: no run store on this pod"))
	}
	now := w.now()
	run, err := w.runs.Run(ctx, job.Args.RunID)
	if err != nil {
		return fmt.Errorf("SyncScopeWorker: %w", err)
	}
	if run == nil {
		logger.Debug().Msg("scope job's run is closed; nothing to read")
		return nil
	}
	budget := now.Add(scopeJobTimeout - scopeSpoolReserve)
	if run.Deadline.Before(budget) {
		budget = run.Deadline
	}
	if budget.Sub(now) < minScopeBudget {
		// Stay queued past the deadline, so the coordinator counts the unit
		// cut by the budget (and cancels this job) rather than lost.
		logger.Info().Time("deadline", run.Deadline).Msg("scope job started too late in its run; its scopes are left to the run's budget")
		return river.JobSnooze(max(run.Deadline.Sub(now), 0) + scopePoll)
	}
	token := uuid.NewString()
	scopes, ok, err := w.runs.Lease(ctx, run.ID, job.Args.Position, token, now.Add(scopeJobTimeout), now)
	if err != nil {
		return fmt.Errorf("SyncScopeWorker: %w", err)
	}
	if !ok {
		logger.Info().Msg("scope job's unit already reported or is held by a live job")
		return nil
	}
	logger = logger.With().Strs("scopes", scopes).Logger()
	part, collectErr := w.collect(ctx, *run, scopes, budget)
	jobs, err := w.jobs(ctx)
	if err != nil {
		w.release(ctx, run.ID, job.Args.Position, token, "")
		return fmt.Errorf("SyncScopeWorker: %w", err)
	}
	out := unitOutcome{State: unitDone, At: w.now()}
	switch {
	case collectErr == nil:
		if out.Part, err = collect.EncodePart(part); err != nil {
			out = unitOutcome{State: unitFailed, Error: err.Error(), At: out.At}
		}
	case ctx.Err() != nil:
		// The job itself stopped (a shutdown, a cancellation): the retry, or
		// the run's budget cut, owns the unit. A shutdown spends no attempt.
		w.release(ctx, run.ID, job.Args.Position, token, "")
		if snooze := interruptedSnooze(ctx, collectErr); snooze != nil {
			return snooze
		}
		return fmt.Errorf("SyncScopeWorker: %w", collectErr)
	case !errors.Is(collectErr, collect.ErrPermanent) && job.Attempt < scopeJobAttempts:
		w.release(ctx, run.ID, job.Args.Position, token, collectErr.Error())
		logger.Warn().Err(collectErr).Int("attempt", job.Attempt).Msg("scope read failed; retrying")
		return fmt.Errorf("SyncScopeWorker: %w", collectErr)
	default:
		out = unitOutcome{State: unitFailed, Error: collectErr.Error(), At: out.At}
	}
	recorded, err := w.runs.Finish(ctx, run.ID, job.Args.Position, token, out, jobs)
	if err != nil {
		w.release(ctx, run.ID, job.Args.Position, token, "")
		return fmt.Errorf("SyncScopeWorker: %w", err)
	}
	ev := logger.Info()
	if out.State == unitFailed {
		ev = logger.Warn().Str("error", out.Error)
	}
	ev.Str("state", string(out.State)).Bool("recorded", recorded).Int("assets", len(part.Result.Assets)).
		Bool("partial", part.Result.Partial).Dur("elapsed", w.now().Sub(now)).Msg("connector scope collected")
	if out.State == unitFailed && errors.Is(collectErr, collect.ErrPermanent) {
		return river.JobCancel(fmt.Errorf("SyncScopeWorker: %w", collectErr))
	}
	return nil
}

// collect reads scopes with the connector's collector until deadline, drawing
// on the shared rate budget.
func (w *SyncScopeWorker) collect(ctx context.Context, run scopeRun, scopes []string, deadline time.Time) (collect.Part, error) {
	c, err := w.connectors.Get(ctx, run.ConnectorID)
	if err != nil {
		return collect.Part{}, fmt.Errorf("load connector: %w", err)
	}
	if !c.Enabled {
		return collect.Part{}, fmt.Errorf("%w: connector %s is disabled", collect.ErrPermanent, c.ID)
	}
	collector, err := w.registry.For(c.Type)
	if err != nil {
		return collect.Part{}, fmt.Errorf("%w: %w", collect.ErrPermanent, err)
	}
	split, ok := collector.(collect.ScopedCollector)
	if !ok {
		return collect.Part{}, fmt.Errorf("%w: the %s collector does not read scopes", collect.ErrPermanent, c.Type)
	}
	cfg, _ := syncConfig(ctx, w.connectors, c)
	collectCtx, cancel := context.WithDeadlineCause(collect.WithRateBudget(ctx, w.budget), deadline, errCollectionBudget)
	defer cancel()
	part, err := split.CollectScopes(collectCtx, cfg, scopes)
	if err != nil && errors.Is(context.Cause(collectCtx), errCollectionBudget) {
		return collect.Part{}, fmt.Errorf("%w (%s): %w", errCollectionBudget, strings.Join(scopes, ", "), err)
	}
	return part, err
}

// release gives the unit's lease back so a retry can take it, with why the
// attempt failed ("" keeps what is recorded). A failure only makes the retry
// wait for the lease to run out.
func (w *SyncScopeWorker) release(ctx context.Context, runID int64, position int, token, failure string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := w.runs.Release(cleanup, runID, position, token, failure); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("scope job's lease not released; its retry waits for it to run out")
	}
}
