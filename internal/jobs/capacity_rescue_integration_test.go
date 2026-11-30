//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type rescueProbeArgs struct{}

func (rescueProbeArgs) Kind() string { return "capacity_rescue_probe" }

type rescueProbeWorker struct {
	river.WorkerDefaults[rescueProbeArgs]
	remaining chan time.Duration
}

func (w *rescueProbeWorker) Work(ctx context.Context, _ *river.Job[rescueProbeArgs]) error {
	d, _ := ctx.Deadline()
	w.remaining <- time.Until(d)
	select {
	case <-time.After(550 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
	const execution = 700 * time.Millisecond
	mw := &capacityMiddleware{controller: c, rescueAfter: horizon, kinds: map[string]rescueRegistration{rescueProbeArgs{}.Kind(): {timeout: execution, executionTimeout: execution}}}
	workers := river.NewWorkers()
	w := &rescueProbeWorker{remaining: make(chan time.Duration, 2)}
	river.AddWorker(workers, w)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "waits.jsonl"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = logFile.Close() })
	trace := &envelopeTrace{file: logFile}
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"default": {MaxWorkers: 1}}, JobTimeout: execution, RescueStuckJobsAfter: horizon, Middleware: []rivertype.Middleware{&envelopeWaitMiddleware{trace: trace}, mw, &envelopeWaitMiddleware{inside: true}}})
	require.NoError(t, err)
	ins, err := client.Insert(ctx, rescueProbeArgs{}, &river.InsertOpts{MaxAttempts: 1})
	require.NoError(t, err)
	require.NoError(t, client.Start(ctx))
	defer func() { require.NoError(t, client.StopAndCancel(ctx)) }()
	id := ins.Job.ID
	var attempted time.Time
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		if e != nil || row.State != rivertype.JobStateRunning || row.AttemptedAt == nil {
			return false
		}
		attempted = *row.AttemptedAt
		return true
	}, time.Second, 5*time.Millisecond)
	// Release after the latest safe start but before the rescue deadline.
	// Starting this one-attempt job now would give it only part of its timeout.
	time.Sleep(time.Until(attempted.Add(horizon - horizon/10 - execution + 200*time.Millisecond)))
	release()
	<-held
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		return e == nil && row.State == rivertype.JobStateScheduled && row.Attempt == 0 && len(row.Errors) == 0
	}, 3*time.Second, 10*time.Millisecond)
	require.Empty(t, w.remaining)
	_, err = client.JobRetry(ctx, id)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		row, e := client.JobGet(ctx, id)
		return e == nil && row.State == rivertype.JobStateCompleted && row.Attempt == 1 && len(row.Errors) == 0
	}, 4*time.Second, 10*time.Millisecond)
	require.Greater(t, <-w.remaining, execution-100*time.Millisecond)
	_, err = logFile.Seek(0, 0)
	require.NoError(t, err)
	decoder := json.NewDecoder(logFile)
	for _, entered := range []bool{false, true} {
		var event struct {
			Event   string
			Kind    string
			ID      int64   `json:"job_id"`
			Wait    float64 `json:"wait_seconds"`
			Entered bool
		}
		require.NoError(t, decoder.Decode(&event))
		require.Equal(t, "admission_wait", event.Event)
		require.Equal(t, id, event.ID)
		require.Equal(t, rescueProbeArgs{}.Kind(), event.Kind)
		require.Equal(t, entered, event.Entered)
		if !entered {
			require.Greater(t, event.Wait, 0.5)
		}
	}
}
