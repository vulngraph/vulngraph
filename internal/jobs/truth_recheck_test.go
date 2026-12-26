package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correctness"
)

type fakeRechecker struct {
	sum      correctness.Summary
	err      error
	checked  string
	readErr  error
	versions []string
}

func (f *fakeRechecker) RecheckAll(_ context.Context, version string) (correctness.Summary, error) {
	f.versions = append(f.versions, version)
	return f.sum, f.err
}

func (f *fakeRechecker) CheckedVersion(context.Context) (string, error) { return f.checked, f.readErr }

type truthCounts struct{ pass, fail, unknown, calls int }

func (c *truthCounts) ObserveTruthCases(pass, fail, unknown int) {
	c.pass, c.fail, c.unknown = pass, fail, unknown
	c.calls++
}

func TestTruthRecheckWorker(t *testing.T) {
	r := &fakeRechecker{sum: correctness.Summary{Total: 3, Pass: 1, Fail: 1, Unknown: 1, RegressedCount: 1, Regressed: []string{"c1"}}}
	m := &truthCounts{}
	require.NoError(t, NewTruthRecheckWorker(r, "v1.2.3", m).Work(context.Background(), &river.Job[TruthRecheckArgs]{}))
	assert.Equal(t, []string{"v1.2.3"}, r.versions, "a run records the binary version it ran under")
	assert.Equal(t, truthCounts{pass: 1, fail: 1, unknown: 1, calls: 1}, *m)

	r.err = errors.New("pg down")
	require.ErrorContains(t, NewTruthRecheckWorker(r, "v1.2.3", m).Work(context.Background(), &river.Job[TruthRecheckArgs]{}), "truth_case_recheck")
	assert.Equal(t, 1, m.calls, "a failed run leaves the gauge at the last complete one")
	require.NoError(t, NewTruthRecheckWorker(nil, "v1", nil).Work(context.Background(), &river.Job[TruthRecheckArgs]{}), "no rechecker, nothing to do")
}

func TestTruthRecheckRunsOnTheClaimsLane(t *testing.T) {
	require.Equal(t, queueClaims, queueOfKind()[TruthRecheckArgs{}.Kind()])
	opts := TruthRecheckArgs{}.InsertOpts()
	require.Equal(t, 2, opts.MaxAttempts)
	require.Equal(t, uniqueStates, opts.UniqueOpts.ByState, "one queued or running re-check at a time")
	_, ok := queueWorkerCounts[queueClaims]
	require.True(t, ok, "the claims lane declares its concurrency")
}

func TestTruthRecheckIsScheduledEvery30Minutes(t *testing.T) {
	require.Equal(t, 30*time.Minute, truthRecheckInterval)
	require.Contains(t, periodicKinds(t, buildPeriodicJobs(PeriodicConfig{})), TruthRecheckArgs{}.Kind())
}

// After a deploy (a version no completed run recorded) one re-check is
// enqueued behind the boot correlate sweep; the same version enqueues none.
func TestEnqueueTruthRecheckOnNewVersion(t *testing.T) {
	ins := &recordingInserter{}
	before := time.Now()
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{checked: "v1"}, "v2")
	require.Len(t, ins.args, 1)
	require.Equal(t, TruthRecheckArgs{}, ins.args[0])
	assert.Equal(t, queueClaims, ins.opts[0].Queue)
	assert.WithinDuration(t, before.Add(truthRecheckBootDelay), ins.opts[0].ScheduledAt, 5*time.Second)
	assert.Greater(t, truthRecheckBootDelay, correlateBootDelay, "the re-check reads after the boot correlate")

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{checked: "v2"}, "v2")
	assert.Empty(t, ins.args, "the same version is not re-checked at boot")

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, &fakeRechecker{readErr: errors.New("pg down")}, "v2")
	assert.Len(t, ins.args, 1, "an unreadable version re-checks anyway")

	ins = &recordingInserter{}
	EnqueueTruthRecheckOnNewVersion(context.Background(), ins, nil, "v2")
	assert.Empty(t, ins.args)
}
