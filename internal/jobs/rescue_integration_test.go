//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/obs"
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
	inserted, err := client.InsertTx(ctx, tx, RefreshOSVArgs{}, &river.InsertOpts{Queue: queueAdvisories, MaxAttempts: 3,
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
	requireRescueOnlyFailed(t, res.Job)
}

// The same through a running River client with the production worker
// middleware, as a worker pod fetches a kind it has only the stub for: the
// count is recorded from the job context River hands the stub, and the cap
// fires on it.
func TestRescueOnlyHandBacksPersistThroughTheRiverClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool, schema := capacityFairnessPool(t, ctx)
	workers := river.NewWorkers()
	require.True(t, addRescueOnlyWorkers(workers)[RefreshOSVArgs{}.Kind()])
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{
		Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{RefreshOSVArgs{}.InsertOpts().Queue: {MaxWorkers: 1}},
		FetchPollInterval: 200 * time.Millisecond, Middleware: WorkerMiddleware(nil, obs.New()),
	})
	require.NoError(t, err)
	inserted, err := client.Insert(ctx, RefreshOSVArgs{}, &river.InsertOpts{Metadata: []byte(`{"snoozes":500}`)})
	require.NoError(t, err)
	id := inserted.Job.ID
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stop, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		require.NoError(t, client.StopAndCancel(stop))
	})

	first := waitRescueJob(t, ctx, pool, id, func(j *rivertype.JobRow) bool { return rescueHandBacks(j.Metadata) == 1 })
	require.Equal(t, rivertype.JobStateScheduled, first.State, "handed back a minute out")
	require.Equal(t, 0, first.Attempt)

	_, err = pool.Exec(ctx, `UPDATE river_job SET state = 'available', scheduled_at = now(),
		metadata = jsonb_set(metadata, '{output,rescue_hand_backs}', $2::jsonb) WHERE id = $1`, id, rescueOnlyMaxHandBacks-1)
	require.NoError(t, err)
	last := waitRescueJob(t, ctx, pool, id, func(j *rivertype.JobRow) bool { return rescueHandBacks(j.Metadata) == rescueOnlyMaxHandBacks })
	require.Equal(t, rivertype.JobStateScheduled, last.State)

	_, err = pool.Exec(ctx, `UPDATE river_job SET state = 'available', scheduled_at = now() WHERE id = $1`, id)
	require.NoError(t, err)
	requireRescueOnlyFailed(t, waitRescueJob(t, ctx, pool, id, func(j *rivertype.JobRow) bool { return len(j.Errors) > 0 }))
}

// requireRescueOnlyFailed checks a capped job errored once: one attempt
// spent, one recorded error, and left to River's retry (available at once
// when the retry falls inside the scheduler interval), not discarded.
func requireRescueOnlyFailed(t *testing.T, job *rivertype.JobRow) {
	t.Helper()
	require.Equal(t, 1, job.Attempt)
	require.Len(t, job.Errors, 1)
	require.Contains(t, job.Errors[0].Error, "not workable on this pod")
	require.Contains(t, []rivertype.JobState{rivertype.JobStateRetryable, rivertype.JobStateAvailable}, job.State)
}

func waitRescueJob(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id int64, done func(*rivertype.JobRow) bool) *rivertype.JobRow {
	t.Helper()
	exec := riverpgxv5.New(pool).GetExecutor()
	for {
		job, err := exec.JobGetByID(ctx, &riverdriver.JobGetByIDParams{ID: id})
		require.NoError(t, err)
		if done(job) {
			return job
		}
		select {
		case <-ctx.Done():
			t.Fatalf("job %d never reached the expected state: %+v", id, job)
		case <-time.After(50 * time.Millisecond):
		}
	}
}
