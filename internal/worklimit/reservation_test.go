package worklimit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// hold admits keyed sync work and returns its context and release, or the
// refusal. It leaves no waiter behind.
func (c *Controller) hold(ctx context.Context, key string) (context.Context, func(), error) {
	ticket := &waitTicket{key: key}
	defer c.finishWait(Sync, ticket)
	return c.tryAcquire(ctx, Sync, ticket)
}

func TestKeyedSyncsAreAdmittedWhileTheirResultsFitTheReserve(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota = 4
	c.Refresh()
	ctx := context.Background()
	reserve := sample.MemoryLimit * syncReservePercent / 100
	large := reserve * 2 / 5

	// Never seen: limited by count alone, however many start together.
	var release []func()
	for _, key := range []string{"a", "b", "c"} {
		work, done, err := c.hold(ctx, key)
		require.NoError(t, err)
		ObserveHeld(work, large)
		release = append(release, done)
	}
	// Three large results now exceed the reserve. A fourth large one waits; so
	// does a known one that would fit on its own.
	for _, done := range release {
		done()
	}
	require.Zero(t, c.reserved)

	_, doneA, err := c.hold(ctx, "a")
	require.NoError(t, err)
	_, doneB, err := c.hold(ctx, "b")
	require.NoError(t, err, "two large results fit")
	_, _, err = c.hold(ctx, "c")
	require.ErrorIs(t, err, ErrDeferred, "a third would exceed the reserve")
	var refusal *deferral
	require.ErrorAs(t, err, &refusal)
	require.True(t, refusal.waitForSlot, "it waits for a release, not for a snooze")

	_, doneSmall, err := c.hold(ctx, "never-seen")
	require.NoError(t, err, "work of unknown size is not held back by the reserve")
	doneSmall()

	doneA()
	_, doneC, err := c.hold(ctx, "c")
	require.NoError(t, err, "a release makes room")
	doneB()
	doneC()
	require.Zero(t, c.reserved)
}

func TestKeyedSyncLargerThanTheReserveRunsAlone(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota = 4
	c.Refresh()
	ctx := context.Background()
	huge := sample.MemoryLimit

	work, done, err := c.hold(ctx, "huge")
	require.NoError(t, err)
	ObserveHeld(work, huge)
	done()

	_, doneHuge, err := c.hold(ctx, "huge")
	require.NoError(t, err, "nothing else holds a claim, so it must not wait forever")
	work, doneOther, err := c.hold(ctx, "other")
	require.NoError(t, err)
	ObserveHeld(work, 1)
	doneOther()
	_, _, err = c.hold(ctx, "other")
	require.ErrorIs(t, err, ErrDeferred, "known work waits while the oversized one runs")
	doneHuge()
	_, doneOther, err = c.hold(ctx, "other")
	require.NoError(t, err)
	doneOther()
}

func TestObserveHeldReplacesTheClaimOfRunningWork(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota = 4
	c.Refresh()
	ctx := context.Background()
	reserve := sample.MemoryLimit * syncReservePercent / 100

	work, done, err := c.hold(ctx, "a")
	require.NoError(t, err)
	ObserveHeld(work, reserve)
	require.Equal(t, reserve, c.reserved)
	ObserveHeld(work, reserve/4)
	require.Equal(t, reserve/4, c.reserved, "a connector that shrank frees its claim at once")
	done()
	require.Zero(t, c.reserved)

	ObserveHeld(work, reserve)
	require.Zero(t, c.reserved, "a report after release must not leak a claim")
	require.Equal(t, reserve, c.held["a"], "but it is still what the next run will claim")

	ObserveHeld(ctx, reserve)
	ObserveHeld(work, -1)
	require.Equal(t, reserve, c.held["a"])
}

func TestReserveDoesNotApplyWithoutAMemoryLimit(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota, sample.MemoryLimit = 4, 0
	c.Refresh()
	ctx := context.Background()
	for _, key := range []string{"a", "b", "c"} {
		work, done, err := c.hold(ctx, key)
		require.NoError(t, err)
		ObserveHeld(work, 1<<40)
		done()
	}
	var release []func()
	for _, key := range []string{"a", "b", "c"} {
		_, done, err := c.hold(ctx, key)
		require.NoError(t, err, "with no limit there is no reserve to derive")
		release = append(release, done)
	}
	for _, done := range release {
		done()
	}
}

// Work too large to share the reserve runs only when nothing else holds a
// claim. Smaller keyed work arriving later must not keep taking that moment.
func TestLargeKeyedSyncIsNotStarvedByLaterSmallerOnes(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota = 4
	c.Refresh()
	ctx := context.Background()
	reserve := sample.MemoryLimit * syncReservePercent / 100
	learn := func(key string, bytes int64) {
		work, done, err := c.hold(ctx, key)
		require.NoError(t, err)
		ObserveHeld(work, bytes)
		done()
	}
	learn("huge", reserve*2)
	learn("small-1", reserve/4)
	learn("small-2", reserve/4)

	_, doneSmall1, err := c.hold(ctx, "small-1")
	require.NoError(t, err)

	// The huge sync arrives and waits: it keeps its ticket, as a live waiter does.
	huge := &waitTicket{key: "huge"}
	_, _, err = c.tryAcquire(ctx, Sync, huge)
	require.ErrorIs(t, err, ErrDeferred)

	_, _, err = c.hold(ctx, "small-2")
	require.ErrorIs(t, err, ErrDeferred, "a later claim would fit, but it queues behind the waiting large sync")
	_, doneUnknown, err := c.hold(ctx, "never-seen")
	require.NoError(t, err, "work that claims nothing does not occupy the reserve and is not held back")
	doneUnknown()

	doneSmall1()
	_, doneHuge, err := c.tryAcquire(ctx, Sync, huge)
	require.NoError(t, err, "the reserve emptied, so the large sync runs")
	doneHuge()

	_, doneSmall2, err := c.hold(ctx, "small-2")
	require.NoError(t, err, "and the smaller one follows")
	doneSmall2()
	require.Zero(t, c.reserved)
}

// A large waiter that gives up (deadline, snooze, cancel) must not leave later
// work queued behind a ticket nobody holds.
func TestAbandonedLargeWaiterDoesNotBlockLaterWork(t *testing.T) {
	c, sample := testController(t)
	sample.CPUQuota = 4
	c.Refresh()
	ctx := context.Background()
	reserve := sample.MemoryLimit * syncReservePercent / 100
	for key, bytes := range map[string]int64{"huge": reserve * 2, "small-1": reserve / 4, "small-2": reserve / 4} {
		work, done, err := c.hold(ctx, key)
		require.NoError(t, err)
		ObserveHeld(work, bytes)
		done()
	}
	_, doneSmall1, err := c.hold(ctx, "small-1")
	require.NoError(t, err)
	huge := &waitTicket{key: "huge"}
	_, _, err = c.tryAcquire(ctx, Sync, huge)
	require.ErrorIs(t, err, ErrDeferred)
	c.finishWait(Sync, huge)

	_, doneSmall2, err := c.hold(ctx, "small-2")
	require.NoError(t, err)
	doneSmall2()
	doneSmall1()
}
