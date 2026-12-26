package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correctness"
)

type fakeRechecker struct {
	sum     correctness.Summary
	err     error
	checked string
	readErr error
	runs    int
	marked  []string
}

func (f *fakeRechecker) RecheckAll(context.Context) (correctness.Summary, error) {
	f.runs++
	return f.sum, f.err
}

func (f *fakeRechecker) CheckedVersion(context.Context) (string, error) { return f.checked, f.readErr }

func (f *fakeRechecker) MarkVersionChecked(_ context.Context, v string) error {
	f.marked = append(f.marked, v)
	return nil
}

type fakeSweepClock struct{ at time.Time }

func (f fakeSweepClock) LastFullSweepAt(context.Context) (time.Time, error) { return f.at, nil }

type truthCounts struct{ pass, fail, unknown, calls int }

func (c *truthCounts) ObserveTruthCases(pass, fail, unknown int) {
	c.pass, c.fail, c.unknown = pass, fail, unknown
	c.calls++
}

func truthJob(afterDeploy bool) *river.Job[TruthRecheckArgs] {
	return &river.Job[TruthRecheckArgs]{Args: TruthRecheckArgs{AfterDeploy: afterDeploy}}
}

func TestTruthRecheckWorker(t *testing.T) {
	r := &fakeRechecker{checked: "v1.2.3", sum: correctness.Summary{Total: 3, Pass: 1, Fail: 1, Unknown: 1, RegressedCount: 1, Regressed: []string{"c1"}}}
	m := &truthCounts{}
	require.NoError(t, NewTruthRecheckWorker(r, nil, "v1.2.3", m).Work(context.Background(), truthJob(false)))
	assert.Equal(t, truthCounts{pass: 1, fail: 1, unknown: 1, calls: 1}, *m)
	assert.Empty(t, r.marked, "a version already recorded is not recorded again")

	r.err = errors.New("pg down")
	require.ErrorContains(t, NewTruthRecheckWorker(r, nil, "v1.2.3", m).Work(context.Background(), truthJob(false)), "truth_case_recheck")
	assert.Equal(t, 1, m.calls, "a failed run leaves the gauge at the last complete one")
	require.NoError(t, NewTruthRecheckWorker(nil, nil, "v1", nil).Work(context.Background(), truthJob(false)), "no rechecker, nothing to do")
}

// The after-deploy check counts only once a full correlation sweep has
// completed since this process booted: until then the boot run snoozes, and a
// periodic run reads but does not record the version.
func TestTruthRecheckWorker_WaitsForTheBootCorrelate(t *testing.T) {
	r := &fakeRechecker{checked: "v1"}
	w := NewTruthRecheckWorker(r, fakeSweepClock{at: time.Now().Add(-time.Hour)}, "v2", nil)

	var snooze *river.JobSnoozeError
	require.ErrorAs(t, w.Work(context.Background(), truthJob(true)), &snooze, "the boot run waits for the correlate")
	assert.Zero(t, r.runs)

	require.NoError(t, w.Work(context.Background(), truthJob(false)))
	assert.Equal(t, 1, r.runs)
	assert.Empty(t, r.marked, "a periodic run before the boot correlate never records the version")

	w.sweeps = fakeSweepClock{at: time.Now().Add(time.Second)}
	require.NoError(t, w.Work(context.Background(), truthJob(true)))
	assert.Equal(t, []string{"v2"}, r.marked, "a run after the boot correlate records the version")

	r.marked, r.sum = nil, correctness.Summary{Skipped: 4}
	require.NoError(t, w.Work(context.Background(), truthJob(true)))
	assert.Empty(t, r.marked, "a run its budget cut short is not the after-deploy check")
}

func TestTruthRecheckRunsOnItsOwnLane(t *testing.T) {
	require.Equal(t, queueTruths, queueOfKind()[TruthRecheckArgs{}.Kind()])
	opts := TruthRecheckArgs{}.InsertOpts()
	require.Equal(t, 1, opts.MaxAttempts, "one attempt: the next tick is the retry")
	require.Equal(t, uniqueStates, opts.UniqueOpts.ByState, "one queued or running re-check at a time")
	require.True(t, opts.UniqueOpts.ByArgs, "a snoozed after-deploy run must not swallow the periodic runs")
	require.Equal(t, truthsWorkers, queueWorkerCounts[queueTruths], "the lane declares its own concurrency")
	require.Equal(t, 1, truthsWorkers)
	require.NotEqual(t, queueClaims, opts.Queue, "a long run must not starve the claims lane")
}

func TestTruthRecheckIsScheduledEvery30Minutes(t *testing.T) {
	require.Equal(t, 30*time.Minute, truthRecheckInterval)
	require.Contains(t, periodicKinds(t, buildPeriodicJobs(PeriodicConfig{})), TruthRecheckArgs{}.Kind())
}

type duplicateInserter struct{ recordingInserter }

func (d *duplicateInserter) Insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	res, err := d.recordingInserter.Insert(ctx, args, opts)
	res.UniqueSkippedAsDuplicate = true
	return res, err
}

// After a deploy (a version no run recorded) one after-deploy re-check is
// enqueued; the same version enqueues none.
func TestEnqueueTruthRecheckOnNewVersion(t *testing.T) {
	ins := &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{checked: "v1"}, "v2")
	require.Len(t, ins.args, 1)
	require.Equal(t, TruthRecheckArgs{AfterDeploy: true}, ins.args[0])
	assert.Equal(t, queueTruths, ins.opts[0].Queue)

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{checked: "v2"}, "v2")
	assert.Empty(t, ins.args, "the same version is not re-checked at boot")

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{readErr: errors.New("pg down")}, "v2")
	assert.Len(t, ins.args, 1, "an unreadable version re-checks anyway")

	dup := &duplicateInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), dup, &fakeRechecker{checked: "v1"}, "v2")
	assert.Len(t, dup.args, 1, "a duplicate is skipped by River, and logged as already queued")

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, nil, "v2")
	assert.Empty(t, ins.args)
}
