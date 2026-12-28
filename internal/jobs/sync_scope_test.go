package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const (
	testConnector = "conn-1"
	testRun       = int64(4242)
)

func scopeNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("r%d", i)
	}
	return out
}

func isSnooze(err error) bool {
	var snooze *river.JobSnoozeError
	return errors.As(err, &snooze)
}

// One connector's sync is planned into a unit per scope, at most scopeFanOut
// in flight at once; each unit that reports queues the next, the last wakes
// the coordinator, and the coordinator joins every part into one sweep.
func TestScopeRun_FansOutAndFinalizes(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(scopeFanOut + 3)}
	jobs.states[testRun] = rivertype.JobStateScheduled // the coordinator, snoozed
	t0 := time.Now()

	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err), "a planned run waits for its units: %v", err)
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5}, queuedPositions(jobs), "no more than the fan-out is in flight")

	_, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(time.Second))
	require.True(t, isSnooze(err), "nothing has reported yet")

	for pos := range split.scopes {
		spoolUnit(t, store, jobs, split, testRun, pos, t0.Add(time.Minute))
	}
	assert.Len(t, jobs.inserted, len(split.scopes), "each report queued the next pending unit")
	assert.Equal(t, []int64{testRun}, jobs.woken, "the last unit woke the coordinator, once")

	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.NotNil(t, run)
	res, note, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.NoError(t, err)
	assert.Empty(t, note)
	assert.False(t, res.Partial, "every scope reported")
	assert.Len(t, res.Assets, len(split.scopes))
	assert.Len(t, res.CompletedEnumerations, len(split.scopes))
	assert.ElementsMatch(t, split.scopes, res.ReadScopes)
}

// A sweep with fewer than two units is not split: one job collects it.
func TestScopeRun_OneUnitIsNotSplit(t *testing.T) {
	_, err := scopeRunStep(t.Context(), newMemScopeRuns(), newFakeScopeJobs(), fakeSplit{scopes: []string{"r0"}}, nil, testConnector, testRun, time.Now())
	require.ErrorIs(t, err, errNotSplit)
}

// finishedRun plans split's run and spools every unit, as its jobs would.
func finishedRun(t *testing.T, split fakeSplit) (*memScopeRuns, *fakeScopeJobs, scopeRun) {
	t.Helper()
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	for pos := range split.scopes {
		spoolUnit(t, store, jobs, split, testRun, pos, t0)
	}
	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.NoError(t, err)
	require.NotNil(t, run)
	return store, jobs, *run
}

// A scope whose read failed stays partial and unknown, never clean: it is
// unread, the sweep is partial for a reason no budget explains, and nothing
// in it is claimed complete, so nothing there is retired for its absence.
func TestScopeRun_FailedScopeStaysPartial(t *testing.T) {
	split := fakeSplit{scopes: scopeNames(3), fail: map[string]error{"r1": errors.New("AccessDenied")}}
	store, jobs, run := finishedRun(t, split)

	res, _, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, run)
	require.NoError(t, err)
	assert.True(t, res.Partial)
	assert.False(t, res.BudgetOnly, "a failed read is a gap, not a budget")
	assert.Contains(t, res.UnreadScopes, "r1")
	assert.NotContains(t, res.ReadScopes, "r1")
	assert.True(t, slices.ContainsFunc(res.PartialReasons, func(r string) bool { return strings.Contains(r, "r1 not read: AccessDenied") }))
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, "r1/"), "a claim in the failed scope: %s", se.Scope)
	}
	assert.Len(t, res.CompletedEnumerations, 2, "the scopes that reported keep their claims")
}

func TestScopeRun_CompletedUnitWithoutPartIsNotBudgetOnly(t *testing.T) {
	split := fakeSplit{scopes: scopeNames(2)}
	store, jobs, run := finishedRun(t, split)
	store.unit(run.ID, 1).part = nil
	res, _, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, run)
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.False(t, res.BudgetOnly)
	require.Contains(t, res.UnreadScopes, "r1")
	require.Contains(t, strings.Join(res.PartialReasons, "; "), "completed unit has no spooled part")
}

// Retirement acts only on scopes proven complete, whatever the collector's
// Join says: a Join that drops the unread list and keeps a claim naming an
// unread scope is overruled at the chokepoint.
func TestScopeRun_CarelessJoinNeverRetiresAnUnreadScope(t *testing.T) {
	split := fakeSplit{scopes: scopeNames(3), fail: map[string]error{"r2": collect.ErrPermanent}}
	split.join = func(parts []collect.Part, _ []string) collect.Result {
		res := collect.MergeParts(parts)
		res.MarkCompleteFor("acct", "r2/ec2:volumes", []string{"volume"}, 0)
		res.ReadScopes = append(res.ReadScopes, "r2")
		return res
	}
	store, jobs, run := finishedRun(t, split)

	res, _, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, run)
	require.NoError(t, err)
	assert.True(t, res.Partial)
	assert.Contains(t, res.UnreadScopes, "r2")
	assert.NotContains(t, res.ReadScopes, "r2")
	for _, se := range res.CompletedEnumerations {
		assert.NotEqual(t, "r2/ec2:volumes", se.Scope, "a claim on a scope no part read survived the join")
	}
}

// When the run's budget ends with units still out, the coordinator joins
// what reported: the rest are cut as a deadline cuts a collection (a budget
// alone explains it, and the note names them), and their jobs are cancelled.
func TestScopeRun_BudgetEndCutsUnreportedScopes(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(3)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	spoolUnit(t, store, jobs, split, testRun, 0, t0)

	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(scopeRunBudget))
	require.NoError(t, err)
	require.NotNil(t, run, "the budget's end finalizes the run")
	res, note, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.NoError(t, err)
	assert.True(t, res.Partial)
	assert.True(t, res.BudgetOnly)
	assert.ElementsMatch(t, []string{"r1", "r2"}, res.UnreadScopes)
	assert.Contains(t, note, "collection exceeded its time budget")
	assert.Contains(t, note, "r1, r2")
	assert.Len(t, jobs.cancelled, 2, "the units still out are cancelled")
}

// A run in which no unit reported is an error, never an empty inventory.
func TestScopeRun_NothingReportedIsAnError(t *testing.T) {
	split := fakeSplit{scopes: scopeNames(2), fail: map[string]error{"r0": errors.New("x"), "r1": errors.New("y")}}
	store, jobs, run := finishedRun(t, split)
	_, _, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, run)
	require.Error(t, err)
}

// A unit whose job River discarded (its last attempt died) though it never
// reported is failed by the coordinator's next look, and the next pending
// unit is queued in its place, so the run neither stalls nor reads the lost
// scope as read.
func TestScopeRun_LostUnitJobIsFailedAndReplaced(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(scopeFanOut + 1)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	_, ok, err := store.Lease(t.Context(), testRun, 0, "dead", t0.Add(time.Minute), t0)
	require.NoError(t, err)
	require.True(t, ok)
	units, err := store.Units(t.Context(), testRun)
	require.NoError(t, err)
	jobs.states[units[0].JobID] = rivertype.JobStateDiscarded

	_, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(30*time.Second))
	require.True(t, isSnooze(err))
	units, _ = store.Units(t.Context(), testRun)
	assert.Equal(t, unitRunning, units[0].State, "a live lease is not looked up")

	_, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(2*time.Minute))
	require.True(t, isSnooze(err))
	units, _ = store.Units(t.Context(), testRun)
	assert.Equal(t, unitFailed, units[0].State)
	assert.Equal(t, unitQueued, units[scopeFanOut].State, "the pending unit took its place")
}

// Another sync of the connector waits while a run with a live coordinator is
// in flight; a run whose coordinator is gone is closed and replanned.
func TestScopeRun_OneRunPerConnector(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	t0 := time.Now()
	jobs.states[testRun] = rivertype.JobStateScheduled
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))

	_, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun+1, t0)
	require.True(t, isSnooze(err), "a second sync waits its turn")
	open, _ := store.OpenRun(t.Context(), testConnector)
	assert.Equal(t, testRun, open.ID)

	jobs.states[testRun] = rivertype.JobStateDiscarded
	_, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun+1, t0)
	require.True(t, isSnooze(err))
	open, _ = store.OpenRun(t.Context(), testConnector)
	assert.Equal(t, testRun+1, open.ID, "the abandoned run was closed and a new one planned")
}

// scopeConns is the connector the unit jobs read.
type scopeConns struct{ enabled bool }

func (s scopeConns) Get(_ context.Context, id string) (connector.Connector, error) {
	return connector.Connector{ID: id, Type: connector.TypeAWS, Enabled: s.enabled, Config: map[string]string{}}, nil
}

func (scopeConns) ListProvenCapabilities(context.Context, string) ([]connector.ProvenCapability, error) {
	return nil, nil
}

func (scopeConns) AccountName(context.Context, connector.Connector) (string, error) { return "", nil }

func (scopeConns) ScopeReads(context.Context, string) (map[string]time.Time, error) {
	return nil, nil
}

func (scopeConns) RecordScopeReads(context.Context, string, []string, time.Time) error { return nil }

// unitClock is a settable time for the unit worker.
type unitClock struct{ now time.Time }

func (c *unitClock) Now() time.Time { return c.now }

func scopeWorker(store scopeRunStore, jobs scopeJobs, split collect.Collector, now *unitClock) *SyncScopeWorker {
	reg := collect.NewRegistry()
	reg.Register(connector.TypeAWS, split)
	return &SyncScopeWorker{connectors: scopeConns{enabled: true}, registry: reg, runs: store,
		jobs: func(context.Context) (scopeJobs, error) { return jobs, nil }, now: now.Now}
}

func scopeJob(pos, attempt int) *river.Job[SyncScopeArgs] {
	return &river.Job[SyncScopeArgs]{JobRow: &rivertype.JobRow{Attempt: attempt},
		Args: SyncScopeArgs{RunID: testRun, Position: pos, ConnectorID: testConnector}}
}

func plannedRun(t *testing.T, store scopeRunStore, jobs scopeJobs, split fakeSplit, now time.Time) {
	t.Helper()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, now)
	require.True(t, isSnooze(err))
}

// A unit job killed mid-read (a Spot reclaim) holds its lease until it runs
// out; the rescued attempt then takes the unit over and reports it, and
// while the lease lives a second attempt reads nothing twice.
func TestSyncScopeWorker_RescuedJobTakesTheUnitOver(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	now := &unitClock{now: time.Now()}
	plannedRun(t, store, jobs, split, now.now)
	_, ok, err := store.Lease(t.Context(), testRun, 0, "killed", now.now.Add(scopeJobTimeout), now.now)
	require.NoError(t, err)
	require.True(t, ok)
	w := scopeWorker(store, jobs, split, now)

	require.NoError(t, w.Work(t.Context(), scopeJob(0, 2)))
	units, _ := store.Units(t.Context(), testRun)
	assert.Equal(t, unitRunning, units[0].State, "the killed attempt's lease still lives")

	now.now = now.now.Add(scopeJobTimeout + time.Second)
	require.NoError(t, w.Work(t.Context(), scopeJob(0, 2)))
	units, _ = store.Units(t.Context(), testRun)
	assert.Equal(t, unitDone, units[0].State, "the rescued attempt reported the unit")
	parts, _ := store.Parts(t.Context(), testRun)
	p, err := collect.DecodePart(parts[0])
	require.NoError(t, err)
	assert.Equal(t, []string{"r0"}, p.Scopes)
}

// A read that fails retries with its lease handed back; on the last attempt
// the unit is recorded failed, so the run reads it as unread rather than
// waiting on it.
func TestSyncScopeWorker_RetriesThenRecordsTheFailure(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2), fail: map[string]error{"r1": errors.New("connection reset")}}
	now := &unitClock{now: time.Now()}
	plannedRun(t, store, jobs, split, now.now)
	w := scopeWorker(store, jobs, split, now)

	require.Error(t, w.Work(t.Context(), scopeJob(1, 1)), "the first failure retries")
	units, _ := store.Units(t.Context(), testRun)
	assert.Equal(t, unitRunning, units[1].State)
	assert.True(t, units[1].LeaseUntil.IsZero(), "the lease was handed back for the retry")

	require.NoError(t, w.Work(t.Context(), scopeJob(1, scopeJobAttempts)))
	units, _ = store.Units(t.Context(), testRun)
	assert.Equal(t, unitFailed, units[1].State)
	assert.Contains(t, units[1].Error, "connection reset")
}

// A permanent failure (credentials the role does not trust) is recorded at
// once and the job cancelled: retrying cannot fix it.
func TestSyncScopeWorker_PermanentFailureIsRecordedAndCancelled(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2), fail: map[string]error{"r0": fmt.Errorf("%w: not trusted", collect.ErrPermanent)}}
	now := &unitClock{now: time.Now()}
	plannedRun(t, store, jobs, split, now.now)

	err := scopeWorker(store, jobs, split, now).Work(t.Context(), scopeJob(0, 1))
	var cancel *river.JobCancelError
	require.ErrorAs(t, err, &cancel)
	units, _ := store.Units(t.Context(), testRun)
	assert.Equal(t, unitFailed, units[0].State)
}

// A unit job of a closed run, or one started too late to read anything,
// does nothing.
func TestSyncScopeWorker_ClosedOrLateRunReadsNothing(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	now := &unitClock{now: time.Now()}
	plannedRun(t, store, jobs, split, now.now)
	w := scopeWorker(store, jobs, split, now)

	now.now = now.now.Add(scopeRunBudget - minScopeBudget/2)
	require.True(t, isSnooze(w.Work(t.Context(), scopeJob(0, 1))),
		"it stays queued past the deadline, so the coordinator reads the unit cut, not lost")
	units, _ := store.Units(t.Context(), testRun)
	assert.Equal(t, unitQueued, units[0].State, "too late: left to the run's budget cut")

	require.NoError(t, store.CloseRun(t.Context(), testRun))
	require.NoError(t, w.Work(t.Context(), scopeJob(1, 1)))
}
