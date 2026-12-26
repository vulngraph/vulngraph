package worklimit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func refuse(t *testing.T, c *Controller, class Class, ticket *waitTicket) *deferral {
	t.Helper()
	_, release, err := c.tryAcquire(t.Context(), class, ticket)
	if release != nil {
		release()
		t.Fatalf("%s was admitted, want refused", class)
	}
	var d *deferral
	require.ErrorAs(t, err, &d)
	return d
}

func admit(t *testing.T, c *Controller, class Class, ticket *waitTicket) func() {
	t.Helper()
	_, release, err := c.tryAcquire(t.Context(), class, ticket)
	require.NoError(t, err)
	return release
}

func queued(t *testing.T, c *Controller, class Class) *waitTicket {
	t.Helper()
	ticket := &waitTicket{}
	t.Cleanup(func() { c.finishWait(class, ticket) })
	return ticket
}

// setUsed moves the sampled memory and refreshes without changing the clock.
func setUsed(c *Controller, sample *Sample, used int64) {
	sample.MemoryUsed = used
	c.Refresh()
}

func TestHeavyAdmissionBesideLightWork(t *testing.T) {
	const gib = int64(1) << 30
	pause := 4 * gib * pausePercent / 100
	tests := []struct {
		name  string
		class Class
		used  int64
		limit int64
		want  bool
	}{
		{"graph with ample headroom", Graph, 256 * mib, 4 * gib, true},
		{"correlate with ample headroom", Correlate, 256 * mib, 4 * gib, true},
		{"bulk with ample headroom", Bulk, 256 * mib, 4 * gib, true},
		{"graph exactly at reservation plus allowance", Graph, pause - defaultGraphReserve - lightAllowance, 4 * gib, true},
		{"graph one byte short", Graph, pause - defaultGraphReserve - lightAllowance + 1, 4 * gib, false},
		{"correlate exactly at its smaller reservation", Correlate, pause - defaultCorrelateReserve - lightAllowance, 4 * gib, true},
		{"graph does not fit where correlate does", Graph, pause - defaultCorrelateReserve - lightAllowance, 4 * gib, false},
		{"tight worker below the pause mark", Correlate, 3000 * mib, 4 * gib, false},
		{"no finite limit is never plenty", Graph, 0, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, sample := ampleController(t)
			sample.MemoryLimit = tc.limit
			setUsed(c, sample, tc.used)
			releaseLight := admit(t, c, Sync, queued(t, c, Sync))
			defer releaseLight()
			c.Refresh() // the sample now shows the light execution
			ticket := queued(t, c, tc.class)
			if tc.want {
				defer admit(t, c, tc.class, ticket)()
				require.Equal(t, 2, len(c.active), "heavy phase runs beside the light one")
				return
			}
			d := refuse(t, c, tc.class, ticket)
			require.True(t, d.waitForSlot)
			require.Contains(t, d.reason, "draining active work")
		})
	}
}

func TestHeavyAdmissionAloneNeedsNoHeadroom(t *testing.T) {
	c, sample := ampleController(t)
	setUsed(c, sample, 3000*mib)
	defer admit(t, c, Graph, queued(t, c, Graph))()
}

func TestUnknownTelemetryAdmitsNothing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(c *Controller, sample *Sample)
	}{
		{"read error", func(c *Controller, _ *Sample) {
			c.read = func() (Sample, error) { return Sample{}, errors.New("cgroup unreadable") }
			c.Refresh()
		}},
		{"sample without memory", func(c *Controller, sample *Sample) { sample.MemoryKnown = false; c.Refresh() }},
		{"stale observation", func(c *Controller, sample *Sample) {
			c.now = func() time.Time { return sample.At.Add(3 * time.Second) }
		}},
	} {
		for _, class := range []Class{Sync, Enrich, Graph, Correlate, Bulk} {
			t.Run(tc.name+"/"+string(class), func(t *testing.T) {
				c, sample := ampleController(t)
				tc.break_(c, sample)
				d := refuse(t, c, class, queued(t, c, class))
				require.False(t, d.waitForSlot, "unknown telemetry is returned for a retry, never treated as plenty")
			})
		}
	}
}

func TestLightWorkBesideRunningHeavyPhase(t *testing.T) {
	tests := []struct {
		name string
		used int64
		want bool
	}{
		{"ample headroom", 256 * mib, true},
		{"headroom below the allowance once the heavy phase is counted", 2200 * mib, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, sample := ampleController(t)
			setUsed(c, sample, tc.used)
			defer admit(t, c, Graph, queued(t, c, Graph))()
			ticket := queued(t, c, Enrich)
			if tc.want {
				defer admit(t, c, Enrich, ticket)()
				return
			}
			d := refuse(t, c, Enrich, ticket)
			require.Contains(t, d.reason, "headroom is reserved for the running heavy phase")
		})
	}
}

func TestLightWorkWithoutLimitWaitsForRunningHeavyPhase(t *testing.T) {
	c, sample := ampleController(t)
	sample.MemoryLimit = 0
	c.Refresh()
	defer admit(t, c, Graph, queued(t, c, Graph))()
	refuse(t, c, Sync, queued(t, c, Sync))
}

func TestLaterLightWorkBesideWaitingHeavyPhase(t *testing.T) {
	t.Run("heavy blocked only by another heavy phase", func(t *testing.T) {
		c, _ := ampleController(t)
		releaseGraph := admit(t, c, Graph, queued(t, c, Graph))
		defer releaseGraph()
		refuse(t, c, Correlate, queued(t, c, Correlate))
		defer admit(t, c, Sync, queued(t, c, Sync))()
	})
	t.Run("heavy that fits leaves room for it", func(t *testing.T) {
		c, _ := ampleController(t)
		releaseSync := admit(t, c, Sync, queued(t, c, Sync))
		defer releaseSync()
		heavy := queued(t, c, Graph)
		_, _, _ = c.tryAcquire(t.Context(), Graph, heavy)
		c.finishWait(Graph, heavy)
		blocked := queued(t, c, Correlate)
		_, _, _ = c.tryAcquire(t.Context(), Correlate, blocked)
		defer admit(t, c, Enrich, queued(t, c, Enrich))()
	})
	t.Run("heavy that does not fit is not kept draining by later light work", func(t *testing.T) {
		c, sample := ampleController(t)
		setUsed(c, sample, 2400*mib)
		releaseSync := admit(t, c, Sync, queued(t, c, Sync))
		defer releaseSync()
		heavy := queued(t, c, Graph)
		d := refuse(t, c, Graph, heavy)
		require.Contains(t, d.reason, "draining active work")
		d = refuse(t, c, Sync, queued(t, c, Sync))
		require.Contains(t, d.reason, "so an earlier heavy phase can start")
		releaseSync()
		defer admit(t, c, Graph, heavy)()
	})
}

func TestHeavyWaitingForHeavyDoesNotReportThrottled(t *testing.T) {
	c, _ := ampleController(t)
	defer admit(t, c, Graph, queued(t, c, Graph))()
	for range 20 {
		refuse(t, c, Correlate, queued(t, c, Correlate))
		c.Refresh()
	}
	s := c.Status()
	require.Equal(t, "ready", s.State)
	require.Contains(t, s.Reason, "waiting its turn")
	require.Zero(t, s.Deferred, "waiting in process is not a deferral")
}

// A task with no cgroup CPU quota stays at the full cap, so it reached the
// ready branch and read "memory and CPU are not limiting" with cpu_known false.
// CPU is stated only as far as it was measured.
func TestReadyReasonSaysCPUIsNotMeasuredWithoutTelemetry(t *testing.T) {
	sample := &Sample{At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), MemoryKnown: true, MemoryLimit: 4 << 30, MemoryUsed: 256 << 20}
	c := New(func() (Sample, error) { return *sample, nil })
	c.now = func() time.Time { return sample.At }
	c.Refresh()
	defer admit(t, c, Graph, queued(t, c, Graph))()
	refuse(t, c, Correlate, queued(t, c, Correlate))
	c.Refresh()
	s := c.Status()
	require.Equal(t, "ready", s.State)
	require.False(t, s.CPUKnown)
	require.Contains(t, s.Reason, "waiting its turn")
	require.Contains(t, s.Reason, "CPU is not measured")
	require.NotContains(t, s.Reason, "CPU are not limiting")
	require.NotContains(t, s.Reason, "CPU is not limiting")

	for _, tc := range []struct {
		known bool
		want  string
	}{{false, "CPU is not measured"}, {true, "CPU is not saturated"}} {
		require.Equal(t, tc.want, cpuPhrase(tc.known, "not saturated"))
	}
}

func TestResourceDrainReportsThrottledAndOrderingDoesNot(t *testing.T) {
	c, sample := ampleController(t)
	setUsed(c, sample, 3000*mib)
	defer admit(t, c, Sync, queued(t, c, Sync))()
	refuse(t, c, Graph, queued(t, c, Graph))
	s := c.Status()
	require.Equal(t, "throttled", s.State)
	require.Contains(t, s.Reason, "not enough memory headroom")
}

// A wait that retries on every sample is one wait, not one deferral per sample.
func TestLiveWaitIsNotCountedAsDeferral(t *testing.T) {
	c, _ := testController(t)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	done := make(chan error, 1)
	go func() {
		done <- c.RunBefore(t.Context(), Graph, time.Time{}, func(context.Context) error { return nil })
	}()
	requireLiveWaiters(t, c, Graph, 1)
	for range 50 {
		c.mu.Lock()
		c.notifyLocked() // every sample wakes every waiter, as Monitor does
		c.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	require.Zero(t, c.Status().Deferred)
	releaseSync()
	require.NoError(t, <-done)
	require.Zero(t, c.Status().Deferred)
}

func TestAdmissionReturnedToQueueIsCountedOnce(t *testing.T) {
	c, _ := testController(t)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	err := c.RunBefore(t.Context(), Graph, time.Now().Add(20*time.Millisecond), func(context.Context) error { return nil })
	require.ErrorIs(t, err, ErrDeferred)
	require.EqualValues(t, 1, c.Status().Deferred)
}

func TestGraphWithNothingToServePassesBulkBesideLightWork(t *testing.T) {
	c, _ := ampleController(t)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	releaseCorrelate := admit(t, c, Correlate, queued(t, c, Correlate))
	bulk := queued(t, c, Bulk)
	refuse(t, c, Bulk, bulk)
	graph := &waitTicket{priority: true}
	t.Cleanup(func() { c.finishWait(Graph, graph) })
	refuse(t, c, Graph, graph)
	releaseCorrelate()
	refuse(t, c, Bulk, bulk)
	defer admit(t, c, Graph, graph)()
}

func TestSetReserve(t *testing.T) {
	c, _ := ampleController(t)
	c.SetReserve(Graph, 2000*mib)
	c.SetReserve(Sync, 5)
	c.SetReserve(Bulk, -1)
	require.Equal(t, 2000*mib, c.reserveFor(Graph))
	require.Equal(t, defaultBulkReserve, c.reserveFor(Bulk))
	require.Zero(t, c.reserveFor(Sync))
}

// Light work admitted since the last sample is charged its allowance, so a
// heavy phase cannot slip in on a reading that has not seen it yet.
func TestLightWorkIsChargedUntilNextSample(t *testing.T) {
	c, sample := ampleController(t)
	pause := int64(4<<30) * pausePercent / 100
	setUsed(c, sample, pause-defaultGraphReserve-lightAllowance)
	releaseSync := admit(t, c, Sync, queued(t, c, Sync))
	defer releaseSync()
	heavy := queued(t, c, Graph)
	d := refuse(t, c, Graph, heavy)
	require.Contains(t, d.reason, "draining active work")
	c.Refresh()
	defer admit(t, c, Graph, heavy)()
}
