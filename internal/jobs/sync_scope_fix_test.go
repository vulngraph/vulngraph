package jobs

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// A unit whose scope its own deadline cut reports it both read (it led its
// unit) and unread. The run neither stamps it read, which would send it to
// the back of the next run and let a change probe skip what it never read,
// nor keeps it out of the budget note.
func TestScopeRun_UnitCutByItsDeadlineIsNotStampedRead(t *testing.T) {
	split := fakeSplit{scopes: scopeNames(2)}
	split.join = func(parts []collect.Part, _ []string) collect.Result {
		res := collect.MergeParts(parts)
		res.Partial, res.BudgetOnly = true, true
		res.UnreadScopes = append(res.UnreadScopes, "r0")
		return res
	}
	store, jobs, run := finishedRun(t, split)

	res, note, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, run)
	require.NoError(t, err)
	assert.NotContains(t, res.ReadScopes, "r0", "a cut scope was stamped read")
	assert.Contains(t, res.ReadScopes, "r1")
	assert.Contains(t, note, "collection exceeded its time budget")
	assert.Contains(t, note, "r0")
	assert.Contains(t, note, "a scope job's collection exceeded its time budget (14m0s)",
		"the note names the scope job's budget, which cut it, not the run's")
	assert.NotContains(t, note, "(45m0s)", "no unit was cut by the run's budget")
}

// recordingNotes records what a run notes on its connector.
type recordingNotes struct{ notes []string }

func (r *recordingNotes) NoteScopeRunDeferred(_ context.Context, _, note string) error {
	r.notes = append(r.notes, note)
	return nil
}

// A run in which no unit ran is noted on its connector, as a deferral, so it
// shows on the connectors page instead of only going stale a day later; a run
// that read anything is noted by its sync's outcome as before.
func TestSplitRun_DeferralIsNotedOnTheConnector(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(scopeRunBudget))
	require.NoError(t, err)

	notes := &recordingNotes{}
	s := &splitRun{run: *run, split: split, store: store, jobs: jobs, notes: notes}
	_, _, err = s.collect(t.Context(), &syncPhases{}, nil)
	require.ErrorIs(t, err, worklimit.ErrDeferred)
	require.Equal(t, []string{"no scope job ran within the run's budget (2 scopes); deferred"}, notes.notes)

	store2, jobs2, run2 := finishedRun(t, split)
	notes2 := &recordingNotes{}
	_, _, err = (&splitRun{run: run2, split: split, store: store2, jobs: jobs2, notes: notes2}).collect(t.Context(), &syncPhases{}, nil)
	require.NoError(t, err)
	assert.Empty(t, notes2.notes)
}

// A single-job sync draws on no rate budget: pacing it could only make it
// slower than before; only parallel scope jobs share one (ADR 117).
func TestSingleJobSyncDrawsNoBudget(t *testing.T) {
	src, err := os.ReadFile("sync.go")
	require.NoError(t, err)
	require.NotContains(t, string(src), "WithRateBudget(", "the single-job sync path draws on the shared rate budget")
}

// A run in which no unit ran before its budget ended (a saturated lane, a
// lost worker) read nothing and failed nothing: it is a deferral, not a sync
// error, and the run is closed so the retry plans a fresh one.
func TestScopeRun_NothingRanIsADeferral(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))

	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(scopeRunBudget))
	require.NoError(t, err)
	_, _, err = collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.ErrorIs(t, err, worklimit.ErrDeferred)
	open, _ := store.OpenRun(t.Context(), testConnector)
	assert.Nil(t, open, "the run was closed so the retry replans")
}

// A security-group refresh waits for a run whose coordinator River still
// holds, and closes one whose coordinator is gone instead of waiting on it
// until the connector's next sync.
func TestWaitForRun_ClosesAnOrphanedRun(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	plannedRun(t, store, jobs, fakeSplit{scopes: scopeNames(2)}, time.Now())

	jobs.states[testRun] = rivertype.JobStateScheduled
	require.True(t, isSnooze(waitForRun(t.Context(), store, jobs, testConnector)), "a live run holds the refresh")
	require.True(t, isSnooze(waitForRun(t.Context(), store, nil, testConnector)), "without River the run is taken as live")

	jobs.states[testRun] = rivertype.JobStateDiscarded
	require.NoError(t, waitForRun(t.Context(), store, jobs, testConnector))
	open, _ := store.OpenRun(t.Context(), testConnector)
	assert.Nil(t, open, "the orphaned run was closed")
	require.NoError(t, waitForRun(t.Context(), store, jobs, testConnector), "no run, no wait")
}
