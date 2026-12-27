package jobs

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A coordinator that resumes after its budget ended (a deploy during the
// write phase) finds the cut units' jobs cancelled. They stay cut by the
// budget: never relabelled lost, never failed, so the budget note and the
// budget-only cause survive the resume.
func TestScopeRun_ResumeAfterTheDeadlineKeepsCutUnitsCut(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(3)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	spoolUnit(t, store, jobs, split, testRun, 0, t0)
	end := t0.Add(scopeRunBudget + time.Minute)

	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, end)
	require.NoError(t, err)
	_, _, err = collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.NoError(t, err)
	for _, id := range jobs.cancelled {
		jobs.states[id] = rivertype.JobStateCancelled
	}

	run, err = scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, end.Add(time.Minute))
	require.NoError(t, err)
	res, note, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.NoError(t, err)
	assert.True(t, res.BudgetOnly, "a resumed run still reads its cut units as the budget's doing")
	assert.Contains(t, note, "collection exceeded its time budget")
	units, _ := store.Units(t.Context(), testRun)
	for _, u := range units[1:] {
		assert.NotEqual(t, unitFailed, u.State, "a cut unit was failed as lost on the resume")
	}
}

// A unit whose last attempt failed and was waiting on its retry when the
// run's budget ended is a failure, not a budget cut: the error it recorded
// is named, and the sweep is not budget-only.
func TestScopeRun_RetryPendingAtTheDeadlineIsAFailure(t *testing.T) {
	store, jobs := newMemScopeRuns(), newFakeScopeJobs()
	split := fakeSplit{scopes: scopeNames(2)}
	t0 := time.Now()
	_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
	require.True(t, isSnooze(err))
	spoolUnit(t, store, jobs, split, testRun, 0, t0)
	_, ok, err := store.Lease(t.Context(), testRun, 1, "a1", t0.Add(time.Minute), t0)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, store.Release(t.Context(), testRun, 1, "a1", "operation error STS: AssumeRole, request canceled"))

	run, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0.Add(scopeRunBudget))
	require.NoError(t, err)
	res, note, err := collectScopeRun(t.Context(), store, jobs, &syncPhases{}, split, nil, *run)
	require.NoError(t, err)
	assert.False(t, res.BudgetOnly)
	assert.Empty(t, note, "no scope was cut by the budget alone")
	assert.True(t, slices.ContainsFunc(res.PartialReasons, func(r string) bool { return strings.Contains(r, "r1 not read: operation error STS") }))
}

// The last unit wakes only a coordinator River still holds as waiting: one
// an operator cancelled, or that completed, is never revived to run its write
// phase again.
func TestScopeRun_LastUnitNeverRevivesAFinishedCoordinator(t *testing.T) {
	for _, st := range []rivertype.JobState{rivertype.JobStateCompleted, rivertype.JobStateCancelled, rivertype.JobStateDiscarded} {
		store, jobs := newMemScopeRuns(), newFakeScopeJobs()
		split := fakeSplit{scopes: scopeNames(2)}
		t0 := time.Now()
		_, err := scopeRunStep(t.Context(), store, jobs, split, nil, testConnector, testRun, t0)
		require.True(t, isSnooze(err))
		jobs.states[testRun] = st
		for pos := range split.scopes {
			spoolUnit(t, store, jobs, split, testRun, pos, t0)
		}
		assert.Empty(t, jobs.woken, "a %s coordinator was woken", st)
	}
}

func TestNoteText(t *testing.T) {
	assert.Equal(t, "first line", noteText("first line\nsecond"))
	long := noteText(strings.Repeat("x", 500))
	assert.True(t, strings.HasSuffix(long, "…"))
	assert.LessOrEqual(t, len(long), maxUnitErrorText+len("…"))
}
