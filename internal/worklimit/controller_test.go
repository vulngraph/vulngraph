package worklimit

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

func TestLogCapacityChange_LogsStateTransitionsNotReasonChanges(t *testing.T) {
	var buf bytes.Buffer
	previous := zlog.Logger
	zlog.Logger = zerolog.New(zerolog.SyncWriter(&buf))
	t.Cleanup(func() { zlog.Logger = previous })
	ctx := t.Context()

	state := logCapacityChange(ctx, Status{State: "ready", Reason: "a"}, "")
	require.Equal(t, "ready", state)
	require.Equal(t, 1, strings.Count(buf.String(), "worker capacity changed"))

	state = logCapacityChange(ctx, Status{State: "ready", Reason: "b"}, state)
	require.Equal(t, 1, strings.Count(buf.String(), "worker capacity changed"), "a reason-only change is not logged")

	state = logCapacityChange(ctx, Status{State: "throttled", Reason: "b"}, state)
	require.Equal(t, "throttled", state)
	require.Equal(t, 2, strings.Count(buf.String(), "worker capacity changed"))
}

// testController is a worker whose heavy reservations never fit beside other
// work, so every heavy phase drains and runs alone: the exclusive rule that
// applies whenever headroom is short. ampleController keeps the default
// reservations against a mostly idle 4 GiB worker.
func testController(t *testing.T) (*Controller, *Sample) {
	t.Helper()
	c, sample := ampleController(t)
	for _, class := range []Class{Graph, Correlate, Bulk} {
		c.SetReserve(class, 8<<30)
	}
	return c, sample
}

func ampleController(t *testing.T) (*Controller, *Sample) {
	t.Helper()
	sample := &Sample{At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), MemoryKnown: true,
		MemoryLimit: 4 << 30, MemoryUsed: 256 << 20, CPUQuota: 1, CPUKnown: true}
	c := New(func() (Sample, error) { return *sample, nil })
	c.now = func() time.Time { return sample.At }
	c.Refresh()
	return c, sample
}

// One immediate admission attempt, without leaving a waiter behind. Tests use
// this to hold/release actual work while another Run waits for admission.
func (c *Controller) acquire(ctx context.Context, class Class) (context.Context, func(), error) {
	ticket := &waitTicket{}
	defer c.finishWait(class, ticket)
	return c.tryAcquire(ctx, class, ticket)
}

func TestHeavyPhaseDrainsBeforeWorkAndReleasesOnFailure(t *testing.T) {
	c, _ := testController(t)
	ctx := context.Background()
	_, release, err := c.acquire(ctx, Sync)
	require.NoError(t, err)
	want := errors.New("source unavailable")
	done := runWaitingWork(c, t.Context(), Graph, func(context.Context) error { return want })
	requireLiveWaiters(t, c, Graph, 1)
	_, _, err = c.acquire(ctx, Enrich)
	require.ErrorIs(t, err, ErrDeferred, "new light work cannot starve a waiting heavy phase")
	release()
	require.ErrorIs(t, <-done, want)
	require.ErrorIs(t, c.Run(ctx, Graph, func(context.Context) error {
		_, _, acquireErr := c.acquire(ctx, Correlate)
		require.ErrorIs(t, acquireErr, ErrDeferred)
		return want
	}), want)
	require.NoError(t, c.Run(ctx, Correlate, func(context.Context) error { return nil }))
	require.NoError(t, c.Run(ctx, Enrich, func(context.Context) error { return nil }))
}

func TestMemoryPressureDefersRecoversAndDoesNotReleaseRunningWork(t *testing.T) {
	c, sample := testController(t)
	ctx, release, err := c.acquire(context.Background(), Correlate)
	require.NoError(t, err)
	sample.MemoryUsed = sample.MemoryLimit * 91 / 100
	c.Refresh()
	require.ErrorIs(t, context.Cause(ctx), ErrDeferred)
	require.Len(t, c.active, 1, "cancellation does not release memory held by real work")
	require.ErrorIs(t, c.Run(context.Background(), Graph, func(context.Context) error {
		t.Fatal("must not start native work during pressure")
		return nil
	}), ErrDeferred)
	sample.MemoryUsed = sample.MemoryLimit * 75 / 100
	c.Refresh()
	require.True(t, c.paused, "hysteresis avoids restart at the pause boundary")
	release()
	sample.MemoryUsed = sample.MemoryLimit * 60 / 100
	c.Refresh()
	require.NoError(t, c.Run(context.Background(), Graph, func(context.Context) error { return nil }))
}

func TestBlockedGraphDoesNotStarveOtherWork(t *testing.T) {
	c, sample := testController(t)
	sample.MemoryUsed = 2 << 30
	c.Refresh()
	err := c.Run(context.Background(), Graph, func(ctx context.Context) error {
		return c.CheckHeadroom(ctx, 2<<30)
	})
	require.ErrorIs(t, err, ErrDeferred)
	require.Equal(t, "capacity_blocked", c.Status().State)
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	c.Refresh()
	require.Equal(t, "throttled", c.Status().State)
	sample.MemoryUsed = 2 << 30
	c.Refresh()
	require.Equal(t, "capacity_blocked", c.Status().State, "a cleared transient pressure event must not hide the outstanding replacement refusal")
	require.ErrorIs(t, c.Run(context.Background(), Graph, func(context.Context) error {
		t.Fatal("do not repeatedly load an oversized graph immediately")
		return nil
	}), ErrDeferred)
	require.NoError(t, c.Run(context.Background(), Sync, func(context.Context) error { return nil }))
	require.NoError(t, c.Run(context.Background(), Correlate, func(context.Context) error { return nil }))
	sample.At = sample.At.Add(time.Minute)
	sample.MemoryLimit = 8 << 30
	c.Refresh()
	require.NoError(t, c.Run(context.Background(), Graph, func(ctx context.Context) error {
		return c.CheckHeadroom(ctx, 2<<30)
	}))
	c.Refresh()
	require.Zero(t, c.Status().RequiredFreeBytes)
}

func TestMissingStaleTelemetryAndCancelledWaitDoNotRunWork(t *testing.T) {
	c, sample := testController(t)
	sample.At = sample.At.Add(3 * time.Second)
	require.Equal(t, "unknown", c.Status().State)
	require.ErrorIs(t, c.Run(context.Background(), Sync, func(context.Context) error {
		t.Fatal("stale measurement cannot admit work")
		return nil
	}), ErrDeferred)
	c.read = func() (Sample, error) { return Sample{}, errors.New("permission denied") }
	c.Refresh()
	require.Equal(t, "unknown", c.Status().State)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, c.Run(ctx, Graph, func(context.Context) error { return nil }), context.Canceled)
	require.Empty(t, c.waiting)
}

func TestPressureDeferredHeavyDoesNotReserveAnEmptySlot(t *testing.T) {
	c, sample := testController(t)
	sample.MemoryUsed = sample.MemoryLimit
	c.Refresh()
	require.ErrorIs(t, c.Run(context.Background(), Graph, func(context.Context) error { return nil }), ErrDeferred)
	require.Empty(t, c.waiting)
	sample.MemoryUsed = 0
	c.Refresh()
	require.NoError(t, c.Run(context.Background(), Sync, func(context.Context) error { return nil }))
}

func TestCPUConcurrencyDownshiftsAndRecoversWithinHardwareCeilings(t *testing.T) {
	c, sample := testController(t)
	require.Equal(t, 4, c.Status().SyncConcurrency)
	require.Equal(t, 2, c.Status().EnrichConcurrency)
	sample.At = sample.At.Add(5 * time.Second)
	sample.CPUTime += 5 * time.Second
	c.Refresh()
	require.Equal(t, 2, c.Status().SyncConcurrency)
	require.Equal(t, 1, c.Status().EnrichConcurrency)
	sample.At = sample.At.Add(5 * time.Second)
	c.Refresh()
	require.Equal(t, 3, c.Status().SyncConcurrency)
	require.Equal(t, 2, c.Status().EnrichConcurrency)
	sample.CPUQuota = 8
	for range 20 {
		sample.At = sample.At.Add(5 * time.Second)
		c.Refresh()
	}
	require.Equal(t, 20, c.Status().SyncConcurrency)
	require.Equal(t, 10, c.Status().EnrichConcurrency)
}

func TestHeavyWaitOrderDoesNotDependOnClockPrecision(t *testing.T) {
	c, _ := testController(t)
	ctx := context.Background()
	_, release, err := c.acquire(ctx, Sync)
	require.NoError(t, err)
	started := make(chan Class, 2)
	correlate := waitingWork(c, t.Context(), Correlate, started)
	requireLiveWaiters(t, c, Correlate, 1)
	graph := waitingWork(c, t.Context(), Graph, started)
	requireLiveWaiters(t, c, Graph, 1)
	release()
	require.NoError(t, <-correlate)
	require.NoError(t, <-graph)
	require.Equal(t, Correlate, <-started)
	require.Equal(t, Graph, <-started)
}

func TestPressureCancellationCannotBecomeSuccessAndPanicReleasesAdmission(t *testing.T) {
	c, sample := testController(t)
	err := c.Run(context.Background(), Sync, func(ctx context.Context) error {
		sample.MemoryUsed = sample.MemoryLimit * 91 / 100
		c.Refresh()
		require.ErrorIs(t, context.Cause(ctx), ErrDeferred)
		return nil // a dependency ignored cancellation
	})
	require.ErrorIs(t, err, ErrDeferred)
	sample.MemoryUsed = 0
	c.Refresh()
	require.Panics(t, func() { _ = c.Run(context.Background(), Graph, func(context.Context) error { panic("source panic") }) })
	require.NoError(t, c.Run(context.Background(), Correlate, func(context.Context) error { return nil }))
	require.Empty(t, c.active)
}

func TestMissingCPUTelemetryDoesNotReportOldUtilization(t *testing.T) {
	c, sample := testController(t)
	sample.At = sample.At.Add(5 * time.Second)
	sample.CPUTime = 5 * time.Second
	c.Refresh()
	require.True(t, c.Status().CPUKnown)
	sample.CPUKnown = false
	sample.CPUQuota = 0
	sample.At = sample.At.Add(time.Minute)
	c.Refresh()
	require.False(t, c.Status().CPUKnown)
	require.Zero(t, c.Status().CPUUtilization)
	require.Equal(t, "CPU telemetry unavailable; retaining conservative concurrency limits", c.Status().Reason)
}
