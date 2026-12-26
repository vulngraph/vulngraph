//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

// Through River's own executor and Postgres: the stub's hand-back count is
// persisted on the snooze path, a job that arrives with 500 snoozes of its
// own is handed back, and only the stub's 60th own hand-back ends in a
// failure that spends an attempt.
func TestRescueOnlyHandBacksPersistAndCapOnTheirOwnCount(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, schema := capacityFairnessPool(t, ctx)
	driver := riverpgxv5.New(pool)
	w := rivertest.NewWorker(t, driver, &river.Config{Schema: schema}, river.Worker[RefreshOSVArgs](&rescueOnlyWorker[RefreshOSVArgs]{Worker: &OSVWorker{}}))

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	client, err := river.NewClient(driver, &river.Config{Schema: schema})
	require.NoError(t, err)
	inserted, err := client.InsertTx(ctx, tx, RefreshOSVArgs{}, &river.InsertOpts{Queue: queueEnrich, MaxAttempts: 3,
		Metadata: []byte(`{"snoozes":500}`)})
	require.NoError(t, err)
	job := inserted.Job

	for i := 1; i <= rescueOnlyMaxHandBacks; i++ {
		res, err := w.WorkJob(ctx, t, tx, job)
		require.NoError(t, err, "hand-back %d", i)
		require.Equal(t, river.EventKindJobSnoozed, res.EventKind, "hand-back %d", i)
		require.Equal(t, i, rescueHandBacks(res.Job.Metadata), "the stub's own count, persisted")
		require.Equal(t, 0, res.Job.Attempt, "a hand-back spends no attempt")
		job = res.Job
	}
	res, err := w.WorkJob(ctx, t, tx, job)
	require.ErrorIs(t, err, errRescueOnly)
	require.Equal(t, river.EventKindJobFailed, res.EventKind)
	require.Equal(t, rivertype.JobStateRetryable, res.Job.State, "past the cap the job errors and River retries it")
	require.Equal(t, 1, res.Job.Attempt)
}
