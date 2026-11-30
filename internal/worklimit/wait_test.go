package worklimit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func waitingWork(c *Controller, ctx context.Context, class Class, started chan<- Class) <-chan error {
	return runWaitingWork(c, ctx, class, func(context.Context) error { started <- class; return nil })
}

func runWaitingWork(c *Controller, ctx context.Context, class Class, work func(context.Context) error) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- fmt.Errorf("waiting work panic: %v", p)
			}
		}()
		done <- c.Run(ctx, class, work)
	}()
	return done
}

func requireLiveWaiters(t *testing.T, c *Controller, class Class, count int) {
	t.Helper()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		n := 0
		for _, waitingClass := range c.waiting {
			if waitingClass == class {
				n++
			}
		}
		return n == count
	}, time.Second, time.Millisecond)
}

func TestSlotReleaseWakesWorkWithoutDurableRetry(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Graph)
	require.NoError(t, err)
	started := make(chan Class, 2)
	done := waitingWork(c, t.Context(), Correlate, started)
	requireLiveWaiters(t, c, Correlate, 1)
	select {
	case <-started:
		t.Fatal("work ran before admission")
	default:
	}
	release()
	require.NoError(t, <-done)
	require.Equal(t, Correlate, <-started)
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Empty(t, c.active)
	require.Empty(t, c.waiting)
}

func TestCancelOneHeavyWaiterPreservesOtherAndClassOrder(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	defer release()
	started := make(chan Class, 3)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := waitingWork(c, ctx, Graph, started)
	requireLiveWaiters(t, c, Graph, 1)
	graph := waitingWork(c, t.Context(), Graph, started)
	requireLiveWaiters(t, c, Graph, 2)
	correlate := waitingWork(c, t.Context(), Correlate, started)
	requireLiveWaiters(t, c, Correlate, 1)
	cancel()
	require.ErrorIs(t, <-canceled, context.Canceled)
	requireLiveWaiters(t, c, Graph, 1)
	release()
	require.NoError(t, <-graph)
	require.NoError(t, <-correlate)
	require.Equal(t, Graph, <-started)
	require.Equal(t, Correlate, <-started)
}

func TestCancelOnlyWaiterRemovesDrainPreference(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := waitingWork(c, ctx, Graph, make(chan Class, 1))
	requireLiveWaiters(t, c, Graph, 1)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.NoError(t, c.Run(t.Context(), Enrich, func(context.Context) error { return nil }))
	require.Empty(t, c.waiting)
}

func TestLightAdmissionDeadlineDefersWithoutReservingIdleCapacity(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Graph)
	require.NoError(t, err)
	called := false
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	err = c.Run(ctx, Sync, func(context.Context) error { called = true; return nil })
	require.ErrorIs(t, err, ErrDeferred)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, called)
	require.Empty(t, c.waiting)
	release()
	require.NoError(t, c.Run(t.Context(), Sync, func(context.Context) error { called = true; return nil }))
	require.True(t, called)
	require.Empty(t, c.waiting)
}

func TestPressureDoesNotWaitForSlots(t *testing.T) {
	c, sample := testController(t)
	sample.MemoryUsed = sample.MemoryLimit
	c.Refresh()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.ErrorIs(t, c.Run(ctx, Sync, func(context.Context) error { t.Fatal("pressure admitted work"); return nil }), ErrDeferred)
}

func TestLiveWaitKeepsEarlierHeavyPreferenceUntilRelease(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	defer release()
	started := make(chan Class, 2)
	done := waitingWork(c, t.Context(), Graph, started)
	requireLiveWaiters(t, c, Graph, 1)
	select {
	case err := <-done:
		t.Fatalf("live heavy waiter must not become a snoozed drain reservation: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	_, _, err = c.acquire(t.Context(), Enrich)
	require.ErrorIs(t, err, ErrDeferred, "new light work must not keep the live heavy waiter draining forever")
	release()
	require.NoError(t, c.Run(t.Context(), Sync, func(context.Context) error { started <- Sync; return nil }))
	require.NoError(t, <-done)
	require.Equal(t, Graph, <-started)
	require.Equal(t, Sync, <-started)
}

func TestPressureWakesHeavyWaiterWithoutReleasingUncooperativeWork(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown=%t", unknown), func(t *testing.T) {
			c, sample := testController(t)
			active, release, err := c.acquire(t.Context(), Sync)
			require.NoError(t, err)
			defer release()
			done := waitingWork(c, t.Context(), Graph, make(chan Class, 1))
			requireLiveWaiters(t, c, Graph, 1)
			sample.MemoryKnown = !unknown
			sample.MemoryUsed = sample.MemoryLimit
			c.Refresh()
			select {
			case err := <-done:
				require.ErrorIs(t, err, ErrDeferred)
			case <-time.After(time.Second):
				t.Fatal("pressure must wake a heavy waiter before the active lease finishes")
			}
			c.mu.Lock()
			require.Len(t, c.active, 1)
			require.Empty(t, c.waiting, "a deferred job cannot reserve a vacant slot")
			c.mu.Unlock()
			if !unknown {
				require.ErrorIs(t, context.Cause(active), ErrDeferred)
			}
			sample.MemoryKnown = true
			sample.MemoryUsed = 0
			c.Refresh()
			_, _, err = c.acquire(t.Context(), Graph)
			require.ErrorIs(t, err, ErrDeferred, "cancellation does not release a callback that still holds its allocations")
			release()
			require.NoError(t, c.Run(t.Context(), Graph, func(context.Context) error { return nil }))
		})
	}
}

func TestAdmissionDeadlineDefersButExecutionDeadlineDoesNot(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	err = c.Run(ctx, Graph, func(context.Context) error { t.Fatal("not admitted"); return nil })
	require.ErrorIs(t, err, ErrDeferred)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, c.waiting)
	release()
	err = c.Run(t.Context(), Graph, func(context.Context) error { return context.DeadlineExceeded })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, ErrDeferred)
}
