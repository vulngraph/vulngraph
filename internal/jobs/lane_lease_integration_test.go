//go:build integration

package jobs

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/migrations"
)

func laneLeasePool(t *testing.T, ctx context.Context) (*pgxpool.Pool, string) {
	t.Helper()
	pool, schema := capacityFairnessPool(t, ctx)
	data, err := migrations.FS.ReadFile("postgres/00064_lane_leases.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
	require.NoError(t, err)
	return pool, schema
}

// pgLeaseMiddleware is one process's lease middleware, with a short TTL.
func pgLeaseMiddleware(pool *pgxpool.Pool) *leaseMiddleware {
	return &leaseMiddleware{leases: &laneLeaseRepo{pool: pool}, lanes: singletonLanes,
		ttl: 2 * time.Second, renewEvery: 200 * time.Millisecond, busy: laneLeaseBusySnooze}
}

// Two control processes overlapping during a deploy share Postgres: while one
// runs a correlate, the other's correlate snoozes and never starts.
func TestLaneLease_PreventsADoubleRunAcrossProcesses(t *testing.T) {
	ctx := t.Context()
	pool, _ := laneLeasePool(t, ctx)
	first, second := pgLeaseMiddleware(pool), pgLeaseMiddleware(pool)

	running, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- first.Work(ctx, &rivertype.JobRow{ID: 1, Queue: queueCorrelate}, func(context.Context) error {
			close(running)
			<-release
			return nil
		})
	}()
	<-running
	// Outlive the TTL: the renewals keep the lane.
	time.Sleep(3 * time.Second)
	err := second.Work(ctx, &rivertype.JobRow{ID: 2, Queue: queueCorrelate}, func(context.Context) error {
		t.Fatal("a second correlate ran while the first held the lane")
		return nil
	})
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)

	close(release)
	require.NoError(t, <-done)
	var held int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM lane_leases").Scan(&held))
	require.Zero(t, held, "the lease is released when the job ends")
	ran := false
	require.NoError(t, second.Work(ctx, &rivertype.JobRow{ID: 2, Queue: queueCorrelate}, func(context.Context) error { ran = true; return nil }))
	require.True(t, ran)
}

// A holder that died without releasing stops renewing; once its lease has
// expired the next job on the lane takes it over, and not before.
func TestLaneLease_ExpiredLeaseIsTakenOver(t *testing.T) {
	ctx := t.Context()
	pool, _ := laneLeasePool(t, ctx)
	_, err := pool.Exec(ctx, `INSERT INTO lane_leases (lane, holder, job_id, expires_at) VALUES ($1, 'killed task', 7, now() + interval '1 second')`, queueDangling)
	require.NoError(t, err)
	mw := pgLeaseMiddleware(pool)

	err = mw.Work(ctx, &rivertype.JobRow{ID: 8, Queue: queueDangling}, func(context.Context) error {
		t.Fatal("took a live lease")
		return nil
	})
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)

	time.Sleep(1500 * time.Millisecond)
	var holder string
	require.NoError(t, mw.Work(ctx, &rivertype.JobRow{ID: 8, Queue: queueDangling}, func(context.Context) error {
		return pool.QueryRow(ctx, "SELECT holder FROM lane_leases WHERE lane = $1", queueDangling).Scan(&holder)
	}))
	require.True(t, strings.HasPrefix(holder, "8/"), "the expired lease went to the new job, held by %q", holder)
}

// A holder whose lease was taken over while it was partitioned stops its work
// at the next renewal instead of running beside the new holder.
func TestLaneLease_LostLeaseCancelsTheHolder(t *testing.T) {
	ctx := t.Context()
	pool, _ := laneLeasePool(t, ctx)
	err := pgLeaseMiddleware(pool).Work(ctx, &rivertype.JobRow{ID: 1, Queue: queueFeeds}, func(work context.Context) error {
		_, err := pool.Exec(ctx, "UPDATE lane_leases SET holder = 'new holder' WHERE lane = $1", queueFeeds)
		require.NoError(t, err)
		select {
		case <-work.Done():
			return work.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	})
	require.ErrorIs(t, err, errLaneLeaseLost)
}

type interruptProbeArgs struct{}

func (interruptProbeArgs) Kind() string { return "interrupt_probe" }

// interruptProbeWorker stands in for a sync: it runs until the shutdown
// cancels it, then returns what SyncWorker.Work returns for an interrupted sync.
type interruptProbeWorker struct {
	river.WorkerDefaults[interruptProbeArgs]
	started chan struct{}
}

func (w *interruptProbeWorker) Work(ctx context.Context, _ *river.Job[interruptProbeArgs]) error {
	close(w.started)
	<-ctx.Done()
	if snooze := interruptedSnooze(ctx, ctx.Err()); snooze != nil {
		return snooze
	}
	return ctx.Err()
}

// A sync cut off by the worker's shutdown goes back to the queue without
// spending an attempt, so a deploy or a Spot reclaim never uses up its retries.
func TestInterruptedSyncSnoozesWithoutSpendingAnAttempt(t *testing.T) {
	ctx := t.Context()
	pool, schema := capacityFairnessPool(t, ctx)
	workers := river.NewWorkers()
	w := &interruptProbeWorker{started: make(chan struct{})}
	river.AddWorker(workers, w)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers,
		Queues: map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 1}}, SoftStopTimeout: 100 * time.Millisecond})
	require.NoError(t, err)
	ins, err := client.Insert(ctx, interruptProbeArgs{}, &river.InsertOpts{MaxAttempts: 1})
	require.NoError(t, err)

	process, shutdown := context.WithCancel(ctx)
	require.NoError(t, client.Start(WithShutdownSignal(process)))
	<-w.started
	shutdown() // SIGTERM
	stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	require.NoError(t, client.Stop(stopCtx))

	job, err := client.JobGet(ctx, ins.Job.ID)
	require.NoError(t, err)
	require.Contains(t, []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStateScheduled}, job.State)
	require.Zero(t, job.Attempt, "the interrupted attempt is not spent")
	require.Empty(t, job.Errors)
}

// A short kind left running by a dead process is rescued after its own age by
// River's own rescue update; another kind keeps River's hour.
func TestShortRescuer_RescuesKilledShortKinds(t *testing.T) {
	ctx := t.Context()
	pool, schema := capacityFairnessPool(t, ctx)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	require.NoError(t, err)
	insert := func(args river.JobArgs, ranFor time.Duration) int64 {
		t.Helper()
		res, err := client.Insert(ctx, args, &river.InsertOpts{Queue: "probe", MaxAttempts: 3})
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `UPDATE river_job SET state = 'running', attempt = 1,
			attempted_at = now() - make_interval(secs => $2), attempted_by = ARRAY['dead-task'] WHERE id = $1`,
			res.Job.ID, ranFor.Seconds())
		require.NoError(t, err)
		return res.Job.ID
	}
	killedBatch := insert(enrichwork.EnrichBatchArgs{Shard: 1}, 12*time.Minute)
	liveBatch := insert(enrichwork.EnrichBatchArgs{Shard: 2}, 5*time.Minute)
	correlate := insert(CorrelateArgs{ChangedIDs: []string{"a"}}, 30*time.Minute)

	n, err := rescueShortKinds(ctx, riverpgxv5.New(pool).GetExecutor(), shortRescueAges(), time.Now())
	require.NoError(t, err)
	require.Equal(t, 1, n)
	for id, want := range map[int64]rivertype.JobState{
		killedBatch: rivertype.JobStateRetryable,
		liveBatch:   rivertype.JobStateRunning,
		correlate:   rivertype.JobStateRunning,
	} {
		job, err := client.JobGet(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, job.State, "job %d", id)
	}
	job, err := client.JobGet(ctx, killedBatch)
	require.NoError(t, err)
	require.Len(t, job.Errors, 1)
	require.Contains(t, job.Errors[0].Error, "short-lane rescuer")
}
