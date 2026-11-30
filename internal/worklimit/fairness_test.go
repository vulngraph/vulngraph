package worklimit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// The light waiter predates the second heavy phase. A later heavy arrival
// must not repeatedly bypass it while memory and CPU telemetry remain healthy.
func TestWaitingLightWorkPrecedesLaterHeavyPhase(t *testing.T) {
	c, _ := testController(t)
	ctx := context.Background()
	_, firstRelease, err := c.acquire(ctx, Graph)
	require.NoError(t, err)
	defer firstRelease()
	light := &waitTicket{}
	defer c.finishWait(Enrich, light)
	_, _, err = c.tryAcquire(ctx, Enrich, light)
	require.ErrorIs(t, err, ErrDeferred)
	later := &waitTicket{}
	defer c.finishWait(Correlate, later)
	_, _, err = c.tryAcquire(ctx, Correlate, later)
	require.ErrorIs(t, err, ErrDeferred)
	firstRelease()
	_, laterRelease, err := c.tryAcquire(ctx, Correlate, later)
	if laterRelease != nil {
		defer laterRelease()
	}
	require.ErrorIs(t, err, ErrDeferred, "later heavy work must not bypass an earlier live enrichment waiter")
	_, lightRelease, err := c.tryAcquire(ctx, Enrich, light)
	require.NoError(t, err)
	lightRelease()
	_, laterRelease, err = c.tryAcquire(ctx, Correlate, later)
	require.NoError(t, err)
	laterRelease()
}

func TestEarlierLightCohortKeepsConcurrencyCapsAndCannotGrowPastHeavy(t *testing.T) {
	c, _ := testController(t)
	c.status.SyncConcurrency, c.status.EnrichConcurrency = 2, 1
	ctx := t.Context()
	_, releaseGraph, err := c.acquire(ctx, Graph)
	require.NoError(t, err)
	defer releaseGraph()
	queue := func(class Class) *waitTicket {
		ticket := &waitTicket{}
		t.Cleanup(func() { c.finishWait(class, ticket) })
		_, _, e := c.tryAcquire(ctx, class, ticket)
		require.ErrorIs(t, e, ErrDeferred)
		return ticket
	}
	first, second, third := queue(Sync), queue(Sync), queue(Sync)
	enrich := queue(Enrich)
	heavy := queue(Correlate)
	late := queue(Sync)
	releaseGraph()
	_, oneDone, err := c.tryAcquire(ctx, Sync, first)
	require.NoError(t, err)
	defer oneDone()
	_, twoDone, err := c.tryAcquire(ctx, Sync, second)
	require.NoError(t, err)
	defer twoDone()
	_, enrichDone, err := c.tryAcquire(ctx, Enrich, enrich)
	require.NoError(t, err)
	defer enrichDone()
	_, _, err = c.tryAcquire(ctx, Sync, third)
	require.ErrorIs(t, err, ErrDeferred, "earlier tickets cannot bypass the class concurrency cap")
	oneDone()
	_, _, err = c.tryAcquire(ctx, Sync, late)
	require.ErrorIs(t, err, ErrDeferred, "new light work cannot extend the earlier cohort")
	_, threeDone, err := c.tryAcquire(ctx, Sync, third)
	require.NoError(t, err)
	defer threeDone()
	_, _, err = c.tryAcquire(ctx, Correlate, heavy)
	require.ErrorIs(t, err, ErrDeferred, "heavy work must still be exclusive")
	twoDone()
	enrichDone()
	threeDone()
	_, heavyDone, err := c.tryAcquire(ctx, Correlate, heavy)
	require.NoError(t, err)
	defer heavyDone()
	_, _, err = c.tryAcquire(ctx, Sync, late)
	require.ErrorIs(t, err, ErrDeferred)
	heavyDone()
	_, lateDone, err := c.tryAcquire(ctx, Sync, late)
	require.NoError(t, err)
	lateDone()
	require.Empty(t, c.active)
	require.Empty(t, c.waiting)
}

func TestCancelEarlierLightWaiterUnblocksFollowingHeavy(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Graph)
	require.NoError(t, err)
	defer release()
	lightCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	light := runWaitingWork(c, lightCtx, Enrich, func(context.Context) error {
		t.Error("cancelled light waiter entered Work")
		return nil
	})
	requireLiveWaiters(t, c, Enrich, 1)
	heavy := runWaitingWork(c, t.Context(), Correlate, func(context.Context) error { return nil })
	requireLiveWaiters(t, c, Correlate, 1)
	cancel()
	require.ErrorIs(t, <-light, context.Canceled)
	requireLiveWaiters(t, c, Enrich, 0)
	release()
	require.NoError(t, <-heavy)
	require.Empty(t, c.waiting)
}

func TestPressureRemovesLightWaiterButRetainsActualHeavyLease(t *testing.T) {
	c, sample := testController(t)
	active, release, err := c.acquire(t.Context(), Graph)
	require.NoError(t, err)
	defer release()
	light := runWaitingWork(c, t.Context(), Enrich, func(context.Context) error {
		t.Error("pressure admitted light work")
		return nil
	})
	requireLiveWaiters(t, c, Enrich, 1)
	sample.MemoryUsed = sample.MemoryLimit * 95 / 100
	c.Refresh()
	require.ErrorIs(t, <-light, ErrDeferred)
	require.ErrorIs(t, context.Cause(active), ErrDeferred)
	require.Empty(t, c.waiting)
	require.Len(t, c.active, 1, "cancellation does not release the actual heavy allocation")
	sample.MemoryUsed = 0
	c.Refresh()
	_, _, err = c.acquire(t.Context(), Enrich)
	require.ErrorIs(t, err, ErrDeferred)
	release()
	require.NoError(t, c.Run(t.Context(), Enrich, func(context.Context) error { return nil }))
}
