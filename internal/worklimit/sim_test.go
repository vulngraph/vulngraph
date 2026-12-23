package worklimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// simJob is one execution in a virtual-time run: it arrives, retries admission
// on every tick as a live waiter would, holds its slot, and releases it.
type simJob struct {
	class  Class
	arrive int
	hold   int
	// mem is what the job adds to the worker's memory while it runs.
	mem     int64
	ticket  *waitTicket
	release func()
	started int
	done    int
}

func (j *simJob) wait() int { return j.started - j.arrive }

// runSim advances the controller one second per tick against real admission
// code. It returns the number of refused attempts, which live waiters make on
// every tick and which must not count as deferrals.
func runSim(t *testing.T, c *Controller, sample *Sample, jobs []*simJob, ticks int, observe ...func()) (refusals int) {
	t.Helper()
	for _, j := range jobs {
		j.started, j.done = -1, -1
	}
	base := sample.MemoryUsed
	for tick := 0; tick < ticks; tick++ {
		sample.At = sample.At.Add(time.Second)
		sample.MemoryUsed = base
		for _, j := range jobs {
			if j.started >= 0 && j.done < 0 {
				sample.MemoryUsed += j.mem
			}
		}
		c.Refresh()
		for _, f := range observe {
			f()
		}
		for _, j := range jobs {
			if j.release != nil && j.done < 0 && tick >= j.started+j.hold {
				j.release()
				j.done = tick
			}
		}
		for _, j := range jobs {
			if j.started >= 0 || tick < j.arrive {
				continue
			}
			if j.ticket == nil {
				j.ticket = &waitTicket{}
			}
			_, release, err := c.tryAcquire(t.Context(), j.class, j.ticket)
			if err != nil {
				refusals++
				continue
			}
			c.finishWait(j.class, j.ticket)
			j.release, j.started = release, tick
		}
	}
	for _, j := range jobs {
		c.finishWait(j.class, j.ticket)
		if j.release != nil && j.done < 0 {
			j.release()
		}
	}
	return refusals
}

func lightStream(seconds int) []*simJob {
	var jobs []*simJob
	for s := 0; s < seconds; s++ {
		class := Sync
		if s%2 == 1 {
			class = Enrich
		}
		jobs = append(jobs, &simJob{class: class, arrive: s, hold: 3})
	}
	return jobs
}

func maxWait(jobs []*simJob, class ...Class) int {
	longest := 0
	for _, j := range jobs {
		for _, c := range class {
			if j.class == c {
				if j.started < 0 {
					return 1 << 30
				}
				longest = max(longest, j.wait())
			}
		}
	}
	return longest
}

func TestSimHeavyPhasesShareAWorkerWithHeadroom(t *testing.T) {
	c, sample := ampleController(t)
	light := lightStream(600)
	heavy := []*simJob{
		{class: Graph, arrive: 30, hold: 60},
		{class: Correlate, arrive: 200, hold: 40},
		{class: Bulk, arrive: 300, hold: 50},
		{class: Graph, arrive: 400, hold: 60},
	}
	refusals := runSim(t, c, sample, append(light, heavy...), 700)
	require.Zero(t, maxWait(light, Sync, Enrich), "light work never waits while memory is spare")
	require.Zero(t, maxWait(heavy, Graph, Correlate, Bulk), "heavy work starts at once while memory is spare")
	require.Zero(t, refusals)
	require.Zero(t, c.Status().Deferred)
}

// Without headroom the old exclusive rule applies. Neither side may starve and
// waiting must not be counted as deferral.
func TestSimExclusiveFallbackStarvesNobody(t *testing.T) {
	c, sample := testController(t)
	light := lightStream(600)
	heavy := []*simJob{
		{class: Graph, arrive: 30, hold: 60},
		{class: Correlate, arrive: 200, hold: 40},
		{class: Bulk, arrive: 300, hold: 50},
		{class: Graph, arrive: 400, hold: 60},
	}
	runSim(t, c, sample, append(light, heavy...), 800)
	// Each heavy phase waits only for the light backlog that built up while the
	// previous one ran, and light work for one heavy phase: both stay bounded
	// however long the stream runs.
	require.LessOrEqual(t, maxWait(heavy, Graph, Correlate, Bulk), 70, "a continuous light stream cannot keep a heavy phase draining")
	require.LessOrEqual(t, maxWait(light, Sync, Enrich), 130, "light work waits at most for one heavy phase and the backlog behind it")
	require.Zero(t, c.Status().Deferred, "in-process waits are not deferrals")
}

// Under the exclusive rule admission follows arrival order across heavy phases:
// a light job is never overtaken by a later heavy phase, nor a heavy phase by
// later light work, even with heavy phases arriving back to back.
func TestSimBackToBackHeavyPhasesKeepArrivalOrder(t *testing.T) {
	c, sample := testController(t)
	var heavy []*simJob
	for i := 0; i < 20; i++ {
		heavy = append(heavy, &simJob{class: Correlate, arrive: 10 * i, hold: 20})
	}
	light := lightStream(200)
	runSim(t, c, sample, append(append([]*simJob{}, heavy...), light...), 1000)
	for _, l := range light {
		require.GreaterOrEqual(t, l.started, 0, "light job arriving at %d never ran", l.arrive)
		for _, h := range heavy {
			if h.arrive > l.arrive {
				require.LessOrEqual(t, l.started, h.started, "light job arriving at %d overtaken by heavy phase arriving at %d", l.arrive, h.arrive)
			}
			if l.arrive > h.arrive {
				require.LessOrEqual(t, h.started, l.started, "heavy phase arriving at %d overtaken by light job arriving at %d", h.arrive, l.arrive)
			}
		}
	}
}

func TestSimStatusDuringSteadyLightStreamIsNotThrottled(t *testing.T) {
	c, sample := ampleController(t)
	jobs := append(lightStream(300), &simJob{class: Graph, arrive: 50, hold: 100})
	runSim(t, c, sample, jobs, 400)
	s := c.Status()
	require.NotEqual(t, "throttled", s.State)
	require.Zero(t, s.Deferred)
}

// Memory grows with admitted work, and the worker starts near the point where a
// heavy phase just fits beside a handful of light jobs, so admission moves
// between overlapping and draining. Nothing may starve in either mode.
func TestSimOverlapNearTheHeadroomBoundary(t *testing.T) {
	c, sample := ampleController(t)
	sample.MemoryUsed = 1500 * mib
	light := lightStream(600)
	for _, j := range light {
		j.mem = 150 * mib
	}
	heavy := []*simJob{
		{class: Graph, arrive: 30, hold: 60, mem: defaultGraphReserve},
		{class: Correlate, arrive: 200, hold: 40, mem: defaultCorrelateReserve},
		{class: Bulk, arrive: 300, hold: 50, mem: defaultBulkReserve},
		{class: Graph, arrive: 400, hold: 60, mem: defaultGraphReserve},
	}
	jobs := append(append([]*simJob{}, light...), heavy...)
	var peak int64
	runSim(t, c, sample, jobs, 900, func() { peak = max(peak, sample.MemoryUsed) })
	for _, j := range jobs {
		require.GreaterOrEqual(t, j.started, 0, "%s arriving at %d never ran", j.class, j.arrive)
	}
	t.Logf("heavy wait %d, light wait %d, peak %d MiB", maxWait(heavy, Graph, Correlate, Bulk), maxWait(light, Sync, Enrich), peak/mib)
	require.Positive(t, maxWait(light, Sync, Enrich)+maxWait(heavy, Graph, Correlate, Bulk), "the boundary was reached: some work waited")
	require.LessOrEqual(t, maxWait(heavy, Graph, Correlate, Bulk), 15, "a heavy phase waits at most for the light work running at the time")
	require.LessOrEqual(t, maxWait(light, Sync, Enrich), 45, "light work waits at most for a heavy phase and the drain behind it")
	require.Less(t, peak, sample.MemoryLimit*pausePercent/100, "admission kept the worker below its pause mark")
	require.Zero(t, c.Status().Deferred)
}
