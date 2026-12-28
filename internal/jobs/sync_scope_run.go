// A connector sync split into per-scope jobs (ADR 117).
//
// The sync_connector job coordinates: it plans the sweep's units
// (collect.ScopedCollector.PlanScopes), records the run and queues the first
// units' sync_scope jobs in one transaction, and snoozes. Each unit job reads
// its scopes and spools what it read; the last one to report wakes the
// coordinator. Once every unit has reported, or the run's budget has ended,
// the coordinator joins the parts and writes them through the same write
// phase a single-job sync uses, so retirement, the load-set marker, the
// correlate coalescer and the connector's note see one sweep as before.
//
// A unit that never reports is read nowhere: its scopes are unread, the
// sweep is partial, and nothing in them is complete (holdUnread), whatever
// the collector's Join said.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// scopeRunBudget is how long a split run's units have to report. Its
	// coordinator holds no worker slot while it waits, so it can be longer
	// than a single-job sync's collection budget; what is unread when it
	// ends is cut as a budget cut would be, and leads the next run.
	scopeRunBudget = 45 * time.Minute
	// scopeFanOut bounds the unit jobs of one run in flight, so one
	// connector cannot fill the sync lane (syncWorkers a worker).
	scopeFanOut = 6
	// scopePoll is how often a waiting coordinator looks at its run: the
	// last unit wakes it at once, and this catches a wake that was lost.
	scopePoll = 30 * time.Second
	// scopeJobTimeout is one unit job's River timeout, and its lease: a job
	// rescued after it can take the unit over.
	scopeJobTimeout = 15 * time.Minute
	// scopeSpoolReserve is held back from a unit's collection for spooling
	// what it read.
	scopeSpoolReserve = time.Minute
	// minScopeBudget is the least collection time a unit starts with; one
	// that would get less leaves its scopes to the run's budget cut.
	minScopeBudget = 30 * time.Second
)

// scopeRun is one split sync run. ID is the coordinating sync_connector job's
// id, the sync run id every line of the run carries.
type scopeRun struct {
	ID          int64
	ConnectorID string
	StartedAt   time.Time
	Deadline    time.Time
	FanOut      int
}

type unitState string

const (
	unitPending unitState = "pending"
	unitQueued  unitState = "queued"
	unitRunning unitState = "running"
	unitDone    unitState = "done"
	unitFailed  unitState = "failed"
)

// scopeUnit is one unit of a run: the scopes one job reads.
type scopeUnit struct {
	Position   int
	Scopes     []string
	State      unitState
	JobID      int64
	LeaseUntil time.Time
	Error      string
}

func (u scopeUnit) reported() bool { return u.State == unitDone || u.State == unitFailed }

// unitOutcome is what a unit job records: the encoded Part when it read its
// scopes, or why not.
type unitOutcome struct {
	State unitState
	Part  []byte
	Error string
	At    time.Time
}

// scopeRunStore keeps split runs (scopeRunRepo). Every method that queues a
// unit job does so in the transaction that records why.
type scopeRunStore interface {
	OpenRun(ctx context.Context, connectorID string) (*scopeRun, error)
	Run(ctx context.Context, runID int64) (*scopeRun, error)
	StartRun(ctx context.Context, run scopeRun, units [][]string, jobs scopeJobs) error
	Units(ctx context.Context, runID int64) ([]scopeUnit, error)
	Parts(ctx context.Context, runID int64) (map[int][]byte, error)
	Lease(ctx context.Context, runID int64, position int, token string, until, now time.Time) ([]string, bool, error)
	Release(ctx context.Context, runID int64, position int, token, failure string) error
	Finish(ctx context.Context, runID int64, position int, token string, out unitOutcome, jobs scopeJobs) (bool, error)
	FailUnits(ctx context.Context, run scopeRun, failed map[int]string, now time.Time, jobs scopeJobs) error
	CloseRun(ctx context.Context, runID int64) error
}

// riverScopeJobs is the River client the running job belongs to.
func riverScopeJobs(ctx context.Context) (scopeJobs, error) {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return nil, fmt.Errorf("riverScopeJobs: %w", err)
	}
	return client, nil
}

// splitRun is a split sync this job finalizes.
type splitRun struct {
	run   scopeRun
	split collect.ScopedCollector
	store scopeRunStore
	jobs  scopeJobs
	notes deferralNoter // nil notes nothing
}

// deferralNoter notes a deferred run on its connector (connector.Service).
type deferralNoter interface {
	NoteScopeRunDeferred(ctx context.Context, id, note string) error
}

// noScopeRan is a run in which no scope job ran before its budget ended: a
// capacity deferral (worklimit.ErrDeferred), not a sync outcome.
type noScopeRan struct{ scopes int }

func (e noScopeRan) Error() string {
	return fmt.Sprintf("no scope job ran within the run's budget (%d scopes); deferred", e.scopes)
}

func (noScopeRan) Unwrap() error { return worklimit.ErrDeferred }

// splitStep is the coordinator's turn in Work: nil to collect in this job, a
// run to finalize, or a snooze while the run's scope jobs read. A sync that
// refreshes one security group, or runs outside River, is never split.
func (w *SyncWorker) splitStep(ctx context.Context, job *river.Job[SyncConnectorArgs], connectorID string, collector collect.Collector, cfg map[string]string) (*splitRun, error) {
	split, ok := collector.(collect.ScopedCollector)
	if !ok || w.scopeRuns == nil || job.JobRow == nil || job.Args.SecurityGroupChange != nil {
		return nil, nil
	}
	jobs, err := riverScopeJobs(ctx)
	if err != nil {
		return nil, nil
	}
	run, err := scopeRunStep(ctx, w.scopeRuns, jobs, split, cfg, connectorID, job.ID, time.Now())
	if errors.Is(err, errNotSplit) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &splitRun{run: *run, split: split, store: w.scopeRuns, jobs: jobs, notes: w.deferralNotes()}, nil
}

// deferralNotes is where a deferred run is noted: the connector service, or
// nothing without one (never a typed nil).
func (w *SyncWorker) deferralNotes() deferralNoter {
	if w.connectors == nil {
		return nil
	}
	return w.connectors
}

// resumesScopeRun reports whether job is the coordinator of its connector's
// run in flight, waking to look at it: the sync started when it planned.
func (w *SyncWorker) resumesScopeRun(ctx context.Context, job *river.Job[SyncConnectorArgs], connectorID string) bool {
	if w.scopeRuns == nil || job.JobRow == nil {
		return false
	}
	open, err := w.scopeRuns.OpenRun(ctx, connectorID)
	return err == nil && open != nil && open.ID == job.ID
}

// waitForScopeRun holds a security-group refresh off while a split run of its
// connector is in flight: the run's reads began before the refresh, so its
// write must land first, as the AWS sync guard orders single-job syncs.
func (w *SyncWorker) waitForScopeRun(ctx context.Context, connectorID string) error {
	if w.scopeRuns == nil {
		return nil
	}
	jobs, err := riverScopeJobs(ctx)
	if err != nil {
		jobs = nil
	}
	return waitForRun(ctx, w.scopeRuns, jobs, connectorID)
}

// waitForRun snoozes while connectorID has a run whose coordinator River
// still holds. A run whose coordinator is gone (cancelled, discarded, a close
// that failed) is closed instead, so it cannot hold refreshes off until the
// connector's next sync. Without a River client the run is taken as live.
func waitForRun(ctx context.Context, store scopeRunStore, jobs scopeJobs, connectorID string) error {
	open, err := store.OpenRun(ctx, connectorID)
	if err != nil {
		return fmt.Errorf("waitForScopeRun: %w", err)
	}
	if open == nil {
		return nil
	}
	if jobs == nil || jobAlive(ctx, jobs, open.ID) {
		return river.JobSnooze(scopePoll)
	}
	log.FromContext(ctx).Warn().Int64("abandoned_run", open.ID).Str("connector_id", connectorID).
		Msg("sync: closing a split run whose coordinator is gone, so the refresh can run")
	if err := store.CloseRun(ctx, open.ID); err != nil {
		return fmt.Errorf("waitForScopeRun: %w", err)
	}
	return nil
}

// collect joins the run. A run in which no scope job ran is noted on the
// connector, its status untouched, so a lane that never frees up shows on the
// connectors page instead of only as a sync that goes stale a day later.
func (s *splitRun) collect(ctx context.Context, phases *syncPhases, cfg map[string]string) (collect.Result, string, error) {
	res, note, err := collectScopeRun(ctx, s.store, s.jobs, phases, s.split, cfg, s.run)
	var none noScopeRan
	if errors.As(err, &none) && s.notes != nil {
		if nerr := s.notes.NoteScopeRunDeferred(ctx, s.run.ConnectorID, none.Error()); nerr != nil {
			log.FromContext(ctx).Warn().Err(nerr).Msg("sync: deferred run not noted on the connector")
		}
	}
	return res, note, err
}

// close ends the run once its outcome is recorded, so the next sync plans a
// new one. A sync the worker's shutdown cut off keeps it: the retry joins the
// same parts.
func (s *splitRun) close(ctx context.Context, runErr error) {
	if s == nil || interruptedSnooze(ctx, runErr) != nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.store.CloseRun(cleanup, s.run.ID); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("sync: split run not closed; the next sync closes it once this job is done")
	}
}

// errNotSplit is a sync the coordinator leaves to one job.
var errNotSplit = errors.New("sync not split")

// scopeRunStep is the coordinator's turn: plan a new run, wait on one in
// flight, or hand back the run to finalize. errNotSplit means collect in this
// job; a river.JobSnooze means wait.
func scopeRunStep(ctx context.Context, store scopeRunStore, jobs scopeJobs, split collect.ScopedCollector, cfg map[string]string, connectorID string, jobID int64, now time.Time) (*scopeRun, error) {
	open, err := store.OpenRun(ctx, connectorID)
	if err != nil {
		return nil, err
	}
	if open != nil && open.ID != jobID {
		if jobAlive(ctx, jobs, open.ID) {
			// Another sync of this connector is in flight (a refresh an agent
			// asked for beside a scheduled one): this one waits its turn, so
			// two runs never interleave their reads and writes.
			return nil, river.JobSnooze(scopePoll)
		}
		log.FromContext(ctx).Warn().Int64("abandoned_run", open.ID).Str("connector_id", connectorID).
			Msg("sync: closing a split run whose coordinator is gone; its reads are discarded")
		if err := store.CloseRun(ctx, open.ID); err != nil {
			return nil, err
		}
		open = nil
	}
	if open == nil {
		return nil, planScopeRun(ctx, store, jobs, split, cfg, connectorID, jobID, now)
	}
	units, err := store.Units(ctx, open.ID)
	if err != nil {
		return nil, err
	}
	if !now.Before(open.Deadline) {
		// The budget has ended: what has not reported is cut, not lost, and
		// nothing more is queued.
		return open, nil
	}
	if err := failLostUnits(ctx, store, jobs, *open, units, now); err != nil {
		return nil, err
	}
	if units, err = store.Units(ctx, open.ID); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(units, func(u scopeUnit) bool { return !u.reported() }) {
		return open, nil
	}
	return nil, river.JobSnooze(min(scopePoll, open.Deadline.Sub(now)))
}

// planScopeRun starts a run, or returns errNotSplit when the sweep is not
// worth splitting or could not be planned (the single-job sweep then reports
// whatever stopped the plan).
func planScopeRun(ctx context.Context, store scopeRunStore, jobs scopeJobs, split collect.ScopedCollector, cfg map[string]string, connectorID string, jobID int64, now time.Time) error {
	units, err := split.PlanScopes(ctx, cfg)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: scope plan failed; collecting in one job")
		return errNotSplit
	}
	if len(units) < 2 {
		return errNotSplit
	}
	run := scopeRun{ID: jobID, ConnectorID: connectorID, StartedAt: now, Deadline: now.Add(scopeRunBudget), FanOut: scopeFanOut}
	if err := store.StartRun(ctx, run, units, jobs); err != nil {
		return err
	}
	log.FromContext(ctx).Info().Str("connector_id", connectorID).Int("units", len(units)).Int("fan_out", run.FanOut).
		Time("deadline", run.Deadline).Msg("connector sync split into scope jobs")
	return river.JobSnooze(scopePoll)
}

// jobAlive reports whether River still holds job id as work to do. A job
// that cannot be read is taken as alive: closing a live run would discard
// reads still in flight, and the next look tries again.
func jobAlive(ctx context.Context, jobs scopeJobs, id int64) bool {
	job, err := jobs.JobGet(ctx, id)
	if errors.Is(err, river.ErrNotFound) {
		return false
	}
	if err != nil {
		return true
	}
	switch job.State {
	case rivertype.JobStateCompleted, rivertype.JobStateCancelled, rivertype.JobStateDiscarded:
		return false
	}
	return true
}

// failLostUnits fails the units whose job River no longer holds (discarded
// after its last attempt died, cancelled) though they never reported, and
// tops the run up in their place: a unit job that died on its last attempt
// leaves no one to report it. A unit whose lease is live is not looked up.
func failLostUnits(ctx context.Context, store scopeRunStore, jobs scopeJobs, run scopeRun, units []scopeUnit, now time.Time) error {
	lost := map[int]string{}
	for _, u := range units {
		if u.reported() || u.State == unitPending || u.JobID == 0 || u.LeaseUntil.After(now) {
			continue
		}
		if !jobAlive(ctx, jobs, u.JobID) {
			lost[u.Position] = "its job ended without reporting"
		}
	}
	if len(lost) == 0 {
		return nil
	}
	log.FromContext(ctx).Warn().Int("units", len(lost)).Msg("sync: scope jobs ended without reporting; their scopes are unread")
	return store.FailUnits(ctx, run, lost, now, jobs)
}

// collectScopeRun is collectWithinBudget for a split run: it joins the parts
// the units spooled. A unit that did not report is unread; when the run's
// budget ended first, note says so as a cut collection's does.
func collectScopeRun(ctx context.Context, store scopeRunStore, jobs scopeJobs, phases *syncPhases, split collect.ScopedCollector, cfg map[string]string, run scopeRun) (collect.Result, string, error) {
	units, err := store.Units(ctx, run.ID)
	if err != nil {
		return collect.Result{}, "", err
	}
	encoded, err := store.Parts(ctx, run.ID)
	if err != nil {
		return collect.Result{}, "", err
	}
	var parts []collect.Part
	var unread, cut []string
	var failures []string
	for _, u := range units {
		b, ok := encoded[u.Position]
		if u.State == unitDone && ok {
			p, err := collect.DecodePart(b)
			if err != nil {
				return collect.Result{}, "", fmt.Errorf("collectScopeRun: unit %d: %w", u.Position, err)
			}
			delete(encoded, u.Position) // hold each part once
			parts = append(parts, p)
			continue
		}
		unread = append(unread, u.Scopes...)
		if !u.reported() && u.JobID != 0 {
			// The run's budget ended before it reported: what it reads now is
			// never joined.
			if _, err := jobs.JobCancel(ctx, u.JobID); err != nil && !errors.Is(err, river.ErrNotFound) {
				log.FromContext(ctx).Debug().Err(err).Int64("job_id", u.JobID).Msg("sync: unreported scope job not cancelled")
			}
		}
		// A unit that failed, or whose last attempt failed and was waiting
		// on its retry when the budget ended, is a failure, never a budget cut.
		if u.State == unitFailed || u.Error != "" || u.State == unitDone {
			reason := u.Error
			if u.State == unitDone && !ok {
				reason = "completed unit has no spooled part"
			}
			failures = append(failures, fmt.Sprintf("%s not read: %s", strings.Join(u.Scopes, ", "), noteText(reason)))
			continue
		}
		cut = append(cut, u.Scopes...)
	}
	phases.collect = time.Since(run.StartedAt)
	if len(parts) == 0 && len(failures) == 0 {
		// No unit got to run before the budget ended (the sync lane was full,
		// a worker was lost): nothing was read, and nothing failed. That is a
		// deferral, recorded nowhere, not a sync error; the run is closed so
		// the retry plans a fresh one.
		if err := store.CloseRun(ctx, run.ID); err != nil {
			return collect.Result{}, "", fmt.Errorf("collectScopeRun: %w", err)
		}
		return collect.Result{}, "", noScopeRan{scopes: len(cut)}
	}
	if len(parts) == 0 {
		return collect.Result{}, "", fmt.Errorf("no scope of the split sync reported: %s", strings.Join(append(failures, fmt.Sprintf("%d scopes cut by the run's budget", len(cut))), "; "))
	}
	joinCtx := ctx
	if len(cut) > 0 && len(failures) == 0 {
		joinCtx = collect.WithBudgetCutUnits(ctx)
	}
	res, err := split.Join(joinCtx, cfg, parts, unread)
	if err != nil {
		return collect.Result{}, "", fmt.Errorf("collectScopeRun: join: %w", err)
	}
	holdUnread(&res, unread)
	unitCut := unstampCut(&res)
	if len(failures) > 0 {
		res.BudgetOnly = false
		res.PartialReasons = append(res.PartialReasons, failures...)
	}
	phases.scopes = res.ScopeDurations
	// Each cut names the budget that cut it: the run's for units that never
	// reported, a scope job's own for a scope its unit's deadline cut.
	var notes []string
	if len(cut) > 0 {
		notes = append(notes, budgetNote(run.Deadline.Sub(run.StartedAt).Round(time.Second), cut))
	}
	if len(unitCut) > 0 {
		notes = append(notes, "a scope job's "+budgetNote(scopeJobTimeout-scopeSpoolReserve, unitCut))
	}
	return res, strings.Join(notes, "; "), nil
}

// unstampCut takes out of ReadScopes the scopes a part both read and left
// unread, and returns them. A single-job sweep stamps the scope that led it
// read even when its deadline cut it, so it cannot lead, and starve, every
// sweep after; a unit's scope always leads its own unit, and has a job of its
// own, so there the stamp would only hide the cut: the scope would lose its
// place at the front of the next run and a change probe would skip what it
// never read. It is cut by the budget, and the note says so.
func unstampCut(res *collect.Result) []string {
	var cut []string
	for _, s := range res.ReadScopes {
		if slices.Contains(res.UnreadScopes, s) && !slices.Contains(res.UnreachableScopes, s) {
			cut = append(cut, s)
		}
	}
	res.ReadScopes = slices.DeleteFunc(res.ReadScopes, func(s string) bool { return slices.Contains(cut, s) })
	return cut
}

// maxUnitErrorText bounds a unit's error in the connector's note.
const maxUnitErrorText = 200

// noteText is a unit's error for the connector's note: its first line,
// bounded, so a long collector error does not swamp the note.
func noteText(err string) string {
	err, _, _ = strings.Cut(err, "\n")
	if len(err) > maxUnitErrorText {
		err = strings.ToValidUTF8(err[:maxUnitErrorText], "") + "…"
	}
	return err
}

// holdUnread is the chokepoint for a split sweep's unread scopes, whatever the
// collector's Join made of them: each is unread and not read, the sweep is
// partial, and no claim names one ("<scope>/<family>"), so nothing in a scope
// no part read is retired for its absence.
func holdUnread(res *collect.Result, unread []string) {
	if len(unread) == 0 {
		return
	}
	res.Partial = true
	for _, s := range unread {
		if !slices.Contains(res.UnreadScopes, s) {
			res.UnreadScopes = append(res.UnreadScopes, s)
		}
	}
	res.ReadScopes = slices.DeleteFunc(res.ReadScopes, func(s string) bool { return slices.Contains(unread, s) })
	res.DropCompleteIn(unread)
}
