package worklimit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/memlimit"
)

func TestIdleReclaimRequiresKnownMemoryPressure(t *testing.T) {
	for _, name := range []string{"pressure", "hysteresis", "ready", "unknown", "stale", "unlimited", "cpu", "shutdown"} {
		t.Run(name, func(t *testing.T) {
			c, sample := testController(t)
			calls := 0
			c.reclaimMemory = func() { calls++ }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sample.MemoryUsed = sample.MemoryLimit * 85 / 100
			c.Refresh()
			switch name {
			case "hysteresis":
				sample.MemoryUsed = sample.MemoryLimit * 75 / 100
			case "ready", "cpu":
				sample.MemoryUsed = sample.MemoryLimit / 2
			case "unknown":
				sample.MemoryKnown = false
			case "unlimited":
				sample.MemoryLimit = 0
			case "shutdown":
				cancel()
			}
			c.Refresh()
			if name == "stale" {
				sample.At = sample.At.Add(3 * time.Second)
			}
			if name == "cpu" {
				c.setLimited("throttled", "CPU pressure", sample.At)
			}
			c.reclaimIdle(ctx)
			if name == "pressure" || name == "hysteresis" {
				require.Equal(t, 1, calls)
			} else {
				require.Zero(t, calls)
			}
		})
	}
}

func TestIdleReclaimWaitsForActualCallbackReturn(t *testing.T) {
	c, sample := testController(t)
	calls := 0
	c.reclaimMemory = func() { calls++ }
	entered, leave := make(chan struct{}), make(chan struct{})
	done := runWaitingWork(c, t.Context(), Sync, func(ctx context.Context) error {
		close(entered)
		<-leave // Deliberately ignore cancellation, as a native call can.
		return ctx.Err()
	})
	<-entered
	sample.MemoryUsed = sample.MemoryLimit * 95 / 100
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Zero(t, calls, "canceling a lease must not imply its memory has been released")
	close(leave)
	require.ErrorIs(t, <-done, ErrDeferred)
	c.reclaimIdle(t.Context())
	require.Equal(t, 1, calls)
}

func TestIdleReclaimOncePerEpisodeAndCooldown(t *testing.T) {
	c, sample := testController(t)
	calls := 0
	c.reclaimMemory = func() { calls++ }
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Equal(t, 1, calls)
	sample.At = sample.At.Add(2 * reclaimInterval)
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Equal(t, 1, calls, "live/native/cache pressure must not cause repeated forced collections")
	require.ErrorIs(t, c.Run(t.Context(), Sync, func(context.Context) error {
		t.Fatal("an ineffective reclamation does not clear pressure")
		return nil
	}), ErrDeferred)

	sample.MemoryUsed = sample.MemoryLimit / 2
	c.Refresh()
	require.NoError(t, c.Run(t.Context(), Sync, func(context.Context) error { return nil }))
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Equal(t, 2, calls)
	sample.MemoryUsed = sample.MemoryLimit / 2
	c.Refresh()
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	sample.At = sample.At.Add(reclaimInterval - time.Nanosecond)
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Equal(t, 2, calls, "rapid new pressure episodes still obey the cooldown")
	sample.At = sample.At.Add(time.Nanosecond)
	c.Refresh()
	c.reclaimIdle(t.Context())
	require.Equal(t, 3, calls)
}

// An attempt that cleared the pressure proved the memory was collectable, so
// the next episode must not wait out the interval with nothing running.
func TestIdleReclaimThatClearedPressureDoesNotDelayTheNextEpisode(t *testing.T) {
	c, sample := testController(t)
	calls := 0
	c.reclaimMemory = func() {
		calls++
		sample.MemoryUsed = sample.MemoryLimit / 4
	}
	for episode := 1; episode <= 3; episode++ {
		sample.MemoryUsed = sample.MemoryLimit * 85 / 100
		sample.At = sample.At.Add(10 * time.Second)
		c.Refresh()
		c.reclaimIdle(t.Context())
		require.Equal(t, episode, calls)
		require.NoError(t, c.Run(t.Context(), Sync, func(context.Context) error { return nil }))
	}
}

// The Go runtime must start collecting harder before admission closes, or
// collectable garbage closes it.
func TestGoBudgetSitsBelowThePauseThreshold(t *testing.T) {
	require.Less(t, memlimit.WorkerSharePercent, int64(pausePercent))
	require.GreaterOrEqual(t, memlimit.WorkerSharePercent, int64(resumePercent),
		"a budget below the resume threshold buys nothing and costs collection time")
}

func runCapacityMonitor(c *Controller, ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- fmt.Errorf("capacity monitor panic: %v", p)
			}
		}()
		c.Monitor(ctx)
		done <- nil
	}()
	return done
}

func TestIdleReclaimRetainsExclusionUntilHookReturns(t *testing.T) {
	c, sample := testController(t)
	entered, leave := make(chan struct{}), make(chan struct{})
	c.reclaimMemory = func() { close(entered); <-leave }
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := runCapacityMonitor(c, ctx)
	<-entered
	// Another telemetry reader may see recovered pressure while FreeOSMemory
	// is still running. Neither that observation nor shutdown releases it.
	sample.MemoryUsed = sample.MemoryLimit / 2
	c.Refresh()
	require.Equal(t, "reclaiming unused Go memory before resuming work", c.Status().Reason)
	for _, class := range []Class{Sync, Enrich, Graph} {
		_, _, err := c.acquire(t.Context(), class)
		require.ErrorIs(t, err, ErrDeferred)
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("monitor returned before synchronous reclamation finished: %v", err)
	default:
	}
	close(leave)
	require.NoError(t, <-done)
	require.NoError(t, c.Run(t.Context(), Graph, func(context.Context) error { return nil }))
}

func TestIdleReclaimPreservesGraphHeadroomRefusal(t *testing.T) {
	c, sample := testController(t)
	require.ErrorIs(t, c.CheckHeadroom(t.Context(), sample.MemoryLimit), ErrDeferred)
	sample.MemoryUsed = sample.MemoryLimit * 85 / 100
	c.Refresh()
	c.reclaimMemory = func() { sample.MemoryUsed = sample.MemoryLimit / 2 }
	c.reclaimIdle(t.Context())
	require.Equal(t, "capacity_blocked", c.Status().State)
	require.Equal(t, sample.MemoryLimit, c.Status().RequiredFreeBytes)
	require.NoError(t, c.Run(t.Context(), Sync, func(context.Context) error { return nil }))
}
