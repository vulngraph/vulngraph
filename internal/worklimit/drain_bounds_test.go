package worklimit

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Light work that outlasts the drain does not make the build fail or spend an
// attempt: the check returns ErrDeferred alone and light work resumes.
func TestDrainThatLightWorkOutlastsDefersWithoutNoHeadroom(t *testing.T) {
	c, sample := ampleController(t)
	c.drainMax = 30 * time.Millisecond
	used := liveUsed(c, sample)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1000 * mib)
	c.Refresh()

	err = c.CheckHeadroom(ctx, 3000*mib)
	require.ErrorIs(t, err, ErrDeferred)
	require.NotErrorIs(t, err, ErrNoHeadroom)
	s := c.Status()
	require.NotEqual(t, "capacity_blocked", s.State)
	require.Zero(t, s.RequiredFreeBytes)
	require.EqualValues(t, 1, s.Deferred)
	c.mu.Lock()
	require.False(t, c.heavyDraining, "light work resumes")
	require.False(t, c.heavyChecked, "a phase that built nothing records no peak")
	c.mu.Unlock()
	defer admit(t, c, Enrich, queued(t, c, Enrich))()
}

// The drain stops early enough to leave the build its time.
func TestDrainStopsBeforeThePhaseDeadline(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1000 * mib)
	c.Refresh()
	// The drain should stop at 800 ms, the deadline less the reserve. Each
	// side keeps a wide margin, so a loaded machine's late wake-ups cannot
	// reach the deadline a drain without the reserve runs into.
	const phase, reserve = 2 * time.Second, 1200 * time.Millisecond
	c.buildReserve = reserve
	short, cancel := context.WithTimeout(ctx, phase)
	defer cancel()
	start := time.Now()
	err = c.CheckHeadroom(short, 3000*mib)
	took := time.Since(start)
	require.ErrorIs(t, err, ErrDeferred)
	require.NotErrorIs(t, err, ErrNoHeadroom)
	require.Less(t, took, phase-reserve/2, "the drain stops with the build's reserve still left")
	require.Greater(t, took, (phase-reserve)/2, "the drain waited for the light work")
}

func TestDrainCompletionRebasesThePeakBaseline(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	used.Store(1000 * mib) // a sync holding 1000 MiB
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1500 * mib) // the build has read 500 MiB
	c.Refresh()
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(ctx, 2000*mib) }()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.heavyDraining
	}, 5*time.Second, time.Millisecond)
	used.Store(500 * mib) // only the build's own memory is left
	releaseSync()
	c.Refresh()
	require.NoError(t, <-done)
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Equal(t, int64(0), c.heavyBase, "only the memory the light work freed leaves the baseline")
	require.Equal(t, 500*mib, c.heavyPeak, "the build's own load-set memory stays in its peak")
}

func TestUnknownTelemetryInHeadroomCheckIsCounted(t *testing.T) {
	c, _ := ampleController(t)
	c.read = func() (Sample, error) { return Sample{}, errors.New("cgroup unreadable") }
	require.ErrorIs(t, c.CheckHeadroom(t.Context(), 1), ErrDeferred)
	require.EqualValues(t, 1, c.Status().Deferred)
}

// A light lease that was cancelled but has not returned does not keep sparing
// the heavy phase: pressure that outlasts one sample cancels it too.
func TestPressureSpareEndsWhenCancelledLightWorkDoesNotReturn(t *testing.T) {
	c, sample := ampleController(t)
	lightCtx, releaseLight, err := c.tryAcquire(t.Context(), Sync, queued(t, c, Sync))
	require.NoError(t, err)
	defer releaseLight()
	heavyCtx, releaseHeavy, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseHeavy()

	setUsed(c, sample, sample.MemoryLimit*95/100)
	require.ErrorIs(t, context.Cause(lightCtx), ErrNoHeadroom)
	require.NoError(t, context.Cause(heavyCtx), "spared for the first sample")
	for range 3 {
		setUsed(c, sample, sample.MemoryLimit*95/100)
	}
	require.ErrorIs(t, context.Cause(heavyCtx), ErrNoHeadroom, "the light lease never returned, so the heavy phase is cancelled")
}

// The probe: a sync holds 1000 MiB, the build reads 500 MiB and needs 2000 MiB
// more. Losing the drain must make the next admission drain at admission, not
// re-read the load set beside the same light work to lose again.
func TestLostDrainMakesNextAdmissionDrain(t *testing.T) {
	c, sample := ampleController(t)
	c.drainMax = 30 * time.Millisecond
	used := liveUsed(c, sample)
	used.Store(1000 * mib)
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()

	build := func(ticket *waitTicket) (context.Context, func(), error) {
		return c.tryAcquire(t.Context(), Graph, ticket)
	}
	ctx, release, err := build(queued(t, c, Graph))
	require.NoError(t, err)
	used.Store(1500 * mib)
	c.Refresh()
	err = c.CheckHeadroom(ctx, 2000*mib)
	require.ErrorIs(t, err, ErrDeferred)
	require.NotErrorIs(t, err, ErrNoHeadroom)
	release()
	used.Store(1000 * mib)
	c.Refresh()

	retry := queued(t, c, Graph) // one live waiter, retried as the job would
	_, release, err = build(retry)
	require.Error(t, err, "the same build must not be admitted beside the same light work")
	require.Nil(t, release)
	var d *deferral
	require.ErrorAs(t, err, &d)
	require.Contains(t, d.reason, "draining active work")
	require.True(t, d.waitForSlot)

	releaseSync()
	used.Store(100 * mib)
	c.Refresh()
	ctx, release, err = build(retry)
	require.NoError(t, err)
	used.Store(600 * mib)
	require.NoError(t, c.CheckHeadroom(ctx, 2000*mib))
	release()

	c.mu.Lock()
	floors := len(c.drainFloor)
	c.mu.Unlock()
	require.Zero(t, floors, "a build that passed its check clears the floor")
}

// A phase whose own deadline ends mid-drain is returned to the queue without
// spending an attempt, and remembers what it needed.
func TestDeadlineDuringDrainDefersAndRemembersTheLoss(t *testing.T) {
	c, sample := ampleController(t)
	c.buildReserve = -time.Hour // the deadline, not the drain bound, ends the wait
	used := liveUsed(c, sample)
	used.Store(1000 * mib)
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	ctx, release, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer release()
	used.Store(1500 * mib)
	c.Refresh()
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	err = c.CheckHeadroom(short, 2000*mib)
	require.ErrorIs(t, err, ErrDeferred)
	require.NotErrorIs(t, err, ErrNoHeadroom)
	require.EqualValues(t, 1, c.Status().Deferred)
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Positive(t, c.drainFloor[Graph])
}

func TestReleaseForgetsPressureCancelledLease(t *testing.T) {
	c, sample := ampleController(t)
	_, release, err := c.tryAcquire(t.Context(), Sync, queued(t, c, Sync))
	require.NoError(t, err)
	setUsed(c, sample, sample.MemoryLimit*95/100)
	c.mu.Lock()
	cancelled := len(c.pressureCancelled)
	c.mu.Unlock()
	require.Equal(t, 1, cancelled)
	release()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Empty(t, c.pressureCancelled)
}

// The floor lasts for one more phase. A phase that skips the rebuild never
// reaches the headroom check, and must still clear it.
func TestDrainFloorIsOneShot(t *testing.T) {
	c, sample := ampleController(t)
	c.drainMax = 20 * time.Millisecond
	used := liveUsed(c, sample)
	used.Store(1000 * mib)
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	floor := func() int64 {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.drainFloor[Graph]
	}

	ctx, release, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	used.Store(1500 * mib)
	c.Refresh()
	require.ErrorIs(t, c.CheckHeadroom(ctx, 2000*mib), ErrDeferred)
	release()
	require.Positive(t, floor(), "the lost drain left a floor")

	// The next phase is admitted alone, builds nothing and releases cleanly.
	releaseSync()
	used.Store(100 * mib)
	c.Refresh()
	_, release, err = c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	release()
	require.Zero(t, floor(), "a phase that lost nothing clears the floor")
}

// A phase that loses its drain again keeps the floor for the one after it.
func TestDrainFloorSurvivesAnotherLoss(t *testing.T) {
	c, sample := ampleController(t)
	c.drainMax = 20 * time.Millisecond
	used := liveUsed(c, sample)
	used.Store(1000 * mib)
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	for range 2 {
		c.mu.Lock()
		c.drainFloor[Graph] = 0
		c.mu.Unlock()
		used.Store(1000 * mib)
		c.Refresh()
		ctx, release, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
		require.NoError(t, err)
		used.Store(1500 * mib)
		c.Refresh()
		require.ErrorIs(t, c.CheckHeadroom(ctx, 2000*mib), ErrDeferred)
		release()
		c.mu.Lock()
		floor := c.drainFloor[Graph]
		c.mu.Unlock()
		require.Positive(t, floor)
	}
}

func waitDraining(t *testing.T, c *Controller) {
	t.Helper()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.heavyDraining
	}, 5*time.Second, time.Millisecond)
}

// Light work grows while the build waits, so the peak seen against the old
// baseline is too high. Once the drain is over the peak is what the build holds
// above the rebased baseline.
func TestDrainRebaseDiscardsPeakInflatedByLightWork(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	used.Store(1000 * mib) // a sync holding 1000 MiB
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1500 * mib) // the build has read 500 MiB
	c.Refresh()
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(ctx, 1900*mib) }()
	waitDraining(t, c)
	used.Store(1900 * mib) // the light work grows by 400 MiB
	c.Refresh()
	used.Store(500 * mib) // then ends: the build's own memory is what is left
	releaseSync()
	c.Refresh()
	require.NoError(t, <-done)
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Equal(t, 500*mib, c.heavyPeak, "the growth of the light work is not the build's")
}

// The baseline cannot push the peak below zero when usage at the drain's start
// was already under the baseline the phase was admitted at.
func TestDrainRebasePeakIsNeverNegative(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	used.Store(1000 * mib)
	c.Refresh()
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(800 * mib) // the sync already shrank by 200 MiB
	c.Refresh()
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(ctx, 2600*mib) }()
	waitDraining(t, c)
	used.Store(300 * mib)
	releaseSync()
	c.Refresh()
	require.NoError(t, <-done)
	c.mu.Lock()
	defer c.mu.Unlock()
	require.GreaterOrEqual(t, c.heavyPeak, int64(0))
}

// Two refreshes racing publish in the order they read: the older sample never
// lands after the newer one. TestDrainRebaseDiscardsPeakInflatedByLightWork
// failed under load on exactly that: the drain's own refresh read the light
// work's 1900 MiB, the test's refresh then read and published 500 MiB, and the
// drain's stale 1900 MiB landed last, so the build was refused room it had.
func TestRefreshPublishesInReadOrder(t *testing.T) {
	c, sample := ampleController(t)
	var used atomic.Int64
	used.Store(1900 * mib)
	inRead, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	base := *sample
	c.read = func() (Sample, error) {
		s := base
		s.MemoryUsed = used.Load()
		if calls.Add(1) == 1 {
			close(inRead)
			<-release
		}
		return s, nil
	}
	older := make(chan struct{})
	go func() { defer close(older); c.Refresh() }()
	<-inRead
	used.Store(500 * mib)
	newer := make(chan struct{})
	go func() { defer close(newer); c.Refresh() }()
	// Without the ordering the newer refresh finishes at once, before the older
	// one publishes; with it, it waits for the older one. Either way the older
	// one is let go after this, so neither case hangs.
	select {
	case <-newer:
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-older
	<-newer
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Equal(t, 500*mib, c.status.MemoryUsedBytes, "the last sample read is the one published")
}
