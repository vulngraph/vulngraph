//go:build integration

package jobs

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// Preserve the production placement: graph admission is inside Work, where
// River has installed Worker.Timeout, rather than in global middleware. Work
// measures the admission bound back from that deadline by graphExecution, so
// the timeout leaves a 50ms admission window.
type shortCapacityGraphWorker struct{ EngineRebuildWorker }

func (*shortCapacityGraphWorker) Timeout(*river.Job[EngineRebuildArgs]) time.Duration {
	return graphExecution + 50*time.Millisecond
}

type capacityGraphSyncer struct {
	controller *worklimit.Controller
	calls      atomic.Int64
}

func (s *capacityGraphSyncer) Sync(ctx context.Context) error {
	return s.controller.Run(ctx, worklimit.Graph, func(context.Context) error {
		s.calls.Add(1)
		return nil
	})
}

func TestCapacityGraphAdmissionDeadlineDoesNotSpendRiverAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = pgDSN
	}
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000}, nil
	})
	controller.Refresh()
	hold, started := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	defer release()
	held := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				held <- fmt.Errorf("held work panic: %v", p)
			}
		}()
		held <- controller.Run(ctx, worklimit.Sync, func(context.Context) error {
			close(started)
			<-hold
			return nil
		})
	}()
	<-started
	syncer := &capacityGraphSyncer{controller: controller}
	workers := river.NewWorkers()
	river.AddWorker(workers, &shortCapacityGraphWorker{EngineRebuildWorker{refresh: NewEngineRefresher(syncer, nil, &fakeRefreshCounter{}, &fakeLoadSetMarker{}, nil)}})
	queue := "capacity_deadline_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queue: {MaxWorkers: 1}}, Middleware: WorkerMiddleware(controller, nil)})
	require.NoError(t, err)
	inserted, err := client.Insert(ctx, EngineRebuildArgs{RefreshID: 1}, &river.InsertOpts{Queue: queue, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByQueue: true}})
	require.NoError(t, err)
	defer func() { _, _ = pool.Exec(ctx, "DELETE FROM river_job WHERE id=$1", inserted.Job.ID) }()
	// River derives each job's context from this one, so it must carry no
	// deadline of its own: Work measures admission back from the job's deadline.
	require.NoError(t, client.Start(t.Context()))
	defer func() {
		stopCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = client.StopAndCancel(stopCtx)
	}()
	require.Eventually(t, func() bool {
		row, err := client.JobGet(ctx, inserted.Job.ID)
		return err == nil && (row.State == rivertype.JobStateScheduled || row.State == rivertype.JobStateAvailable) && row.Attempt == 0 && row.ScheduledAt.After(time.Now())
	}, 5*time.Second, 10*time.Millisecond)
	row, err := client.JobGet(ctx, inserted.Job.ID)
	require.NoError(t, err)
	require.Empty(t, row.Errors)
	require.Contains(t, string(row.Metadata), "\"snoozes\"")
	require.Zero(t, syncer.calls.Load())
	release()
	require.NoError(t, <-held)
	controller.Refresh()
	_, err = client.JobRetry(ctx, inserted.Job.ID)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		row, err := client.JobGet(ctx, inserted.Job.ID)
		return err == nil && row.State == rivertype.JobStateCompleted && row.Attempt == 1 && len(row.Errors) == 0
	}, 5*time.Second, 10*time.Millisecond)
	require.EqualValues(t, 1, syncer.calls.Load())
}
