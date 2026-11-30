//go:build integration

package jobs

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type fairCapacityEnrichWorker struct {
	river.WorkerDefaults[EnrichArgs]
	started chan<- string
}

func (*fairCapacityEnrichWorker) Timeout(*river.Job[EnrichArgs]) time.Duration {
	return 250 * time.Millisecond
}
func (w *fairCapacityEnrichWorker) Work(context.Context, *river.Job[EnrichArgs]) error {
	w.started <- "enrich"
	return nil
}

type fairCapacityCorrelateWorker struct {
	river.WorkerDefaults[CorrelateArgs]
	started chan<- string
}

func (w *fairCapacityCorrelateWorker) Work(context.Context, *river.Job[CorrelateArgs]) error {
	w.started <- "correlate"
	return nil
}

func capacityFairnessPool(t *testing.T, ctx context.Context) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	schema := "capacity_fair_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	config.MaxConns = 4
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, dropErr := admin.Exec(cleanup, "DROP SCHEMA "+schema+" CASCADE")
		require.NoError(t, dropErr)
		admin.Close()
	})
	migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Schema: schema})
	require.NoError(t, err)
	_, err = migrator.Migrate(ctx, rivermigrate.DirectionUp, nil)
	require.NoError(t, err)
	return pool, schema
}

// Use real River admission middleware and default fetch timing. The short
// execution timeout starts after admission; waiting owns no work transaction.
func TestCapacityFairAdmissionPreservesWaitingRiverJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, schema := capacityFairnessPool(t, ctx)
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 4 << 30, MemoryUsed: 256 << 20}, nil
	})
	controller.Refresh()
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		controller.Monitor(monitorCtx)
	}()
	defer func() { stopMonitor(); <-monitorDone }()
	hold, holding := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	defer release()
	held := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				held <- fmt.Errorf("held graph panic: %v", p)
			}
		}()
		held <- controller.Run(ctx, worklimit.Graph, func(context.Context) error {
			close(holding)
			<-hold
			return nil
		})
	}()
	<-holding
	started := make(chan string, 2)
	workers := river.NewWorkers()
	river.AddWorker(workers, &fairCapacityEnrichWorker{started: started})
	river.AddWorker(workers, &fairCapacityCorrelateWorker{started: started})
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers,
		Queues:     map[string]river.QueueConfig{"enrich": {MaxWorkers: 1}, "correlate": {MaxWorkers: 1}},
		Middleware: WorkerMiddleware(controller, nil)})
	require.NoError(t, err)
	light, err := client.Insert(ctx, EnrichArgs{FindingID: "waiting"}, &river.InsertOpts{MaxAttempts: 1})
	require.NoError(t, err)
	require.NoError(t, client.Start(ctx))
	defer func() {
		stop, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		require.NoError(t, client.StopAndCancel(stop))
	}()
	waiting := func(id int64, after uint64) {
		require.Eventually(t, func() bool {
			row, e := client.JobGet(ctx, id)
			return e == nil && row.State == rivertype.JobStateRunning && controller.Status().Deferred > after
		}, 5*time.Second, 10*time.Millisecond)
	}
	waiting(light.Job.ID, 0)
	beforeHeavy := controller.Status().Deferred
	heavy, err := client.Insert(ctx, CorrelateArgs{}, &river.InsertOpts{MaxAttempts: 1})
	require.NoError(t, err)
	waiting(heavy.Job.ID, beforeHeavy)
	// This crosses the former five-second light admission timer without
	// expiring the worker's 250ms execution timeout or entering Work early.
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(5200 * time.Millisecond):
	}
	require.Empty(t, started)
	row, err := client.JobGet(ctx, light.Job.ID)
	require.NoError(t, err)
	require.Equal(t, rivertype.JobStateRunning, row.State, "live admission must not lose its place through a durable snooze")
	require.Empty(t, row.Errors)
	require.NotContains(t, string(row.Metadata), "snoozes")
	release()
	require.NoError(t, <-held)
	for _, id := range []int64{light.Job.ID, heavy.Job.ID} {
		require.Eventually(t, func() bool {
			job, e := client.JobGet(ctx, id)
			return e == nil && job.State == rivertype.JobStateCompleted && job.Attempt == 1 && len(job.Errors) == 0
		}, 5*time.Second, 10*time.Millisecond)
	}
	require.Equal(t, "enrich", <-started)
	require.Equal(t, "correlate", <-started)
}
