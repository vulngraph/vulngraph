//go:build integration

package jobs

import (
	"context"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"testing"
	"time"
)

type rescueProbeArgs struct{}

func (rescueProbeArgs) Kind() string { return "capacity_rescue_probe" }

type rescueProbeWorker struct {
	river.WorkerDefaults[rescueProbeArgs]
	deadlines chan time.Time
}

func (w *rescueProbeWorker) Work(ctx context.Context, _ *river.Job[rescueProbeArgs]) error {
	d, _ := ctx.Deadline()
	w.deadlines <- d
	<-ctx.Done()
	return ctx.Err()
}

func TestCapacityRescueHorizonDuringAdmissionAndWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool, schema := capacityFairnessPool(t, ctx)
	c := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1 << 30}, nil
	})
	c.Refresh()
	go c.Monitor(ctx)
	hold, held := make(chan struct{}), make(chan struct{})
	holdCtx, release := context.WithCancel(ctx)
	defer release()
	go func() {
		defer close(held)
		_ = c.Run(holdCtx, worklimit.Graph, func(ctx context.Context) error { close(hold); <-ctx.Done(); return ctx.Err() })
	}()
	<-hold
	const horizon = 2 * time.Second
	mw := &capacityMiddleware{controller: c, rescueAfter: horizon}
	workers := river.NewWorkers()
	w := &rescueProbeWorker{deadlines: make(chan time.Time, 2)}
	river.AddWorker(workers, w)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"default": {MaxWorkers: 1}}, JobTimeout: horizon, RescueStuckJobsAfter: horizon, Middleware: []rivertype.Middleware{mw}})
	require.NoError(t, err)
	ins, err := client.Insert(ctx, rescueProbeArgs{}, &river.InsertOpts{MaxAttempts: 1})
	require.NoError(t, err)
	require.NoError(t, client.Start(ctx))
	defer func() { require.NoError(t, client.StopAndCancel(ctx)) }()
	id := ins.Job.ID
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		return e == nil && row.State == rivertype.JobStateScheduled && row.Attempt == 0 && len(row.Errors) == 0
	}, 5*time.Second, 10*time.Millisecond)
	require.Empty(t, w.deadlines)
	_, err = client.JobRetry(ctx, id)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		return e == nil && row.State == rivertype.JobStateRunning
	}, 5*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	release()
	<-held
	var deadline time.Time
	select {
	case deadline = <-w.deadlines:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		return e == nil && row.State == rivertype.JobStateDiscarded && row.Attempt == 1 && len(row.Errors) == 1 && deadline.Equal(row.AttemptedAt.Add(horizon-horizon/10))
	}, 5*time.Second, 10*time.Millisecond)
}
