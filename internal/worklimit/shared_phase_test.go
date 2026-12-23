package worklimit

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// build runs a heavy phase that grows memory by grow and then passes the
// replacement check, as a phase that rebuilds the graph does.
func build(t *testing.T, c *Controller, sample *Sample, class Class, grow int64, check bool) {
	t.Helper()
	ctx, release, err := c.tryAcquire(t.Context(), class, queued(t, c, class))
	require.NoError(t, err)
	setUsed(c, sample, sample.MemoryUsed+grow)
	if check {
		require.NoError(t, c.CheckHeadroom(ctx, 1))
	}
	release()
	setUsed(c, sample, sample.MemoryUsed-grow)
}

// liveUsed makes the sampled usage safe to change while a phase waits in
// another goroutine.
func liveUsed(c *Controller, sample *Sample) *atomic.Int64 {
	var used atomic.Int64
	used.Store(sample.MemoryUsed)
	base := *sample
	c.read = func() (Sample, error) {
		s := base
		s.MemoryUsed = used.Load()
		return s, nil
	}
	return &used
}

func TestMeasuredPeakRaisesLaterReservation(t *testing.T) {
	c, sample := ampleController(t)
	build(t, c, sample, Correlate, 100*mib, true)
	require.Equal(t, 100*mib, c.peak[Correlate])
	require.Equal(t, defaultCorrelateReserve, c.reserveFor(Correlate), "a small peak does not lower the default")

	build(t, c, sample, Correlate, 2000*mib, true)
	require.Equal(t, 2000*mib, c.reserveFor(Correlate))

	setUsed(c, sample, 1500*mib)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	c.Refresh()
	d := refuse(t, c, Correlate, queued(t, c, Correlate))
	require.Contains(t, d.reason, "draining active work")
}

// A phase that did not rebuild (a signal refresh, a skipped digest) holds
// little and says nothing about what the class needs.
func TestPhaseThatBuildsNothingRecordsNoPeak(t *testing.T) {
	c, sample := ampleController(t)
	build(t, c, sample, Graph, 3000*mib, false)
	require.Zero(t, c.peak[Graph])
	require.Equal(t, defaultGraphReserve, c.reserveFor(Graph))
}

func TestMeasuredPeakNeverFalls(t *testing.T) {
	c, sample := ampleController(t)
	build(t, c, sample, Graph, 2000*mib, true)
	build(t, c, sample, Graph, 10*mib, true)
	build(t, c, sample, Graph, 0, false)
	require.Equal(t, 2000*mib, c.reserveFor(Graph))
}

func TestReserveFuncRaisesReserveButNeverLowersIt(t *testing.T) {
	c, _ := ampleController(t)
	size := int64(3000 * mib)
	c.SetReserveFunc(Graph, func() int64 { return size })
	require.Equal(t, 3000*mib, c.reserveFor(Graph))
	size = 100 * mib
	require.Equal(t, defaultGraphReserve, c.reserveFor(Graph))
	c.SetReserveFunc(Sync, func() int64 { return 1 })
	require.Zero(t, c.reserveFor(Sync))
}

// The running claims of keyed work come out of the headroom.
func TestKeyedClaimIsChargedAgainstHeadroom(t *testing.T) {
	pause := int64(4<<30) * pausePercent / 100
	for _, tc := range []struct {
		name  string
		claim int64
		want  bool
	}{
		{"unknown key claims nothing", 0, true},
		{"large claim leaves no room", 800 * mib, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, sample := ampleController(t)
			c.held["a"] = tc.claim
			setUsed(c, sample, pause-defaultGraphReserve-2*lightAllowance)
			keyed := &waitTicket{key: "a"}
			t.Cleanup(func() { c.finishWait(Sync, keyed) })
			defer admit(t, c, Sync, keyed)()
			c.Refresh()
			heavy := queued(t, c, Graph)
			if tc.want {
				defer admit(t, c, Graph, heavy)()
				return
			}
			d := refuse(t, c, Graph, heavy)
			require.Contains(t, d.reason, "draining active work")
		})
	}
}

// A heavy phase admitted beside light work that then lacks headroom waits for
// the light work instead of failing.
func TestSharedPhaseDrainsLightWorkInsteadOfFailing(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()

	need := int64(3000 * mib)
	used.Store(1000 * mib)
	c.Refresh()
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(ctx, need) }()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.heavyDraining
	}, 5*time.Second, time.Millisecond)

	d := refuse(t, c, Enrich, queued(t, c, Enrich))
	require.Contains(t, d.reason, "waiting for light work to finish")
	s := c.Status()
	require.NotEqual(t, "capacity_blocked", s.State)
	require.Zero(t, s.RequiredFreeBytes)
	select {
	case err := <-done:
		t.Fatalf("returned %v while light work was running", err)
	case <-time.After(20 * time.Millisecond):
	}

	releaseSync()
	used.Store(100 * mib)
	c.Refresh()
	require.NoError(t, <-done)
	require.Zero(t, c.Status().RequiredFreeBytes)
	c.mu.Lock()
	require.False(t, c.heavyDraining)
	c.mu.Unlock()
}

// Alone, a phase that still lacks headroom is refused as before.
func TestSharedPhaseRefusedOnceLightWorkIsGone(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1000 * mib)
	c.Refresh()
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(ctx, 3000*mib) }()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.heavyDraining
	}, 5*time.Second, time.Millisecond)
	releaseSync()
	err = <-done
	require.ErrorIs(t, err, ErrNoHeadroom)
	require.Equal(t, "capacity_blocked", c.Status().State)
}

func TestPhaseAloneIsRefusedWithoutDraining(t *testing.T) {
	c, sample := ampleController(t)
	ctx, release, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer release()
	setUsed(c, sample, 1000*mib)
	require.ErrorIs(t, c.CheckHeadroom(ctx, 3000*mib), ErrNoHeadroom)
}

func TestDrainEndsWithContext(t *testing.T) {
	c, sample := ampleController(t)
	used := liveUsed(c, sample)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	ctx, releaseGraph, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseGraph()
	used.Store(1000 * mib)
	c.Refresh()
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- c.CheckHeadroom(cctx, 3000*mib) }()
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.heavyDraining
	}, 5*time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

// Pressure cancels the light work first and spares the heavy phase beside it.
func TestPressureCancelsLightWorkBeforeSharedHeavyPhase(t *testing.T) {
	c, sample := ampleController(t)
	lightCtx, releaseLight, err := c.tryAcquire(t.Context(), Sync, queued(t, c, Sync))
	require.NoError(t, err)
	defer releaseLight()
	heavyCtx, releaseHeavy, err := c.tryAcquire(t.Context(), Graph, queued(t, c, Graph))
	require.NoError(t, err)
	defer releaseHeavy()

	setUsed(c, sample, sample.MemoryLimit*95/100)
	require.ErrorIs(t, context.Cause(lightCtx), ErrNoHeadroom)
	require.NoError(t, context.Cause(heavyCtx), "the heavy phase keeps its attempt while light work can still free memory")

	releaseLight()
	setUsed(c, sample, sample.MemoryLimit*95/100)
	require.ErrorIs(t, context.Cause(heavyCtx), ErrNoHeadroom)
}

// A heavy phase waiting for an earlier ticket is waiting for its turn, however
// short of memory the worker is: the report must not blame memory for it.
func TestOrderingWaitIsReportedBeforeHeadroomShortage(t *testing.T) {
	c, sample := ampleController(t)
	setUsed(c, sample, 3000*mib)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	c.mu.Lock()
	early := &waitTicket{order: 1}
	c.waitOrder = 1
	c.waiting[early] = Enrich
	c.mu.Unlock()
	t.Cleanup(func() { c.finishWait(Enrich, early) })
	d := refuse(t, c, Graph, queued(t, c, Graph))
	require.Contains(t, d.reason, "earlier work is waiting")
	require.NotEqual(t, "throttled", c.Status().State)
}

func TestDeferralsAfterAdmissionAreCounted(t *testing.T) {
	c, _ := ampleController(t)
	err := c.RunBefore(t.Context(), Sync, time.Now().Add(-time.Second), func(context.Context) error { return nil })
	require.ErrorIs(t, err, ErrDeferred)
	require.EqualValues(t, 1, c.Status().Deferred)

	c, _ = ampleController(t)
	err = c.RunBefore(t.Context(), Sync, time.Time{}, func(ctx context.Context) error {
		c.mu.Lock()
		for _, cancel := range c.active {
			cancel(errors.Join(ErrDeferred, ErrNoHeadroom))
		}
		c.mu.Unlock()
		return nil
	})
	require.ErrorIs(t, err, ErrDeferred)
	require.EqualValues(t, 1, c.Status().Deferred)
}
