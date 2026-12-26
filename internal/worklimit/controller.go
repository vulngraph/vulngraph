package worklimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// Leave room for allocations already in flight. The lower recovery mark
	// prevents admission from oscillating at the pause threshold.
	pausePercent   = 80
	resumePercent  = 70
	cancelPercent  = 90
	RetryAfter     = 15 * time.Second
	sampleInterval = 250 * time.Millisecond
	// A heavy phase admitted beside light work waits at most drainMax for that
	// work to finish so its replacement fits, and stops buildReserve before its
	// own deadline so the build keeps time to run.
	drainMax     = 5 * time.Minute
	buildReserve = 5 * time.Minute
)

// Controller is process-local: one instance must be shared by queues and graph
// startup/recovery paths. At most one heavy phase runs at a time. It starts
// beside light work only while fresh memory telemetry shows headroom for its
// reservation plus a light allowance; otherwise it drains admitted work and runs
// alone. Unknown or stale telemetry admits nothing.
type Controller struct {
	mu sync.Mutex
	// refreshMu orders Refresh's read and publish; never held with mu waiting
	// on it the other way round.
	refreshMu    sync.Mutex
	read         func() (Sample, error)
	now          func() time.Time
	status       Status
	paused       bool
	active       map[uint64]context.CancelCauseFunc
	classes      map[Class]int
	waiting      map[*waitTicket]Class
	next         uint64
	heavy        Class
	blockedAt    time.Time
	lastTune     time.Time
	tuneSample   Sample
	waitOrder    uint64
	lastDeferred time.Time
	lastOrdered  time.Time
	// lastBusy is when light work last waited for a slot at the configured
	// cap; capSync and capEnrich are those caps, set by Refresh.
	lastBusy           time.Time
	capSync, capEnrich int
	changed            chan struct{}
	reclaimMemory      func()
	reclaiming         bool
	reclaimed          bool
	lastReclaim        time.Time
	// reclaimCleared reports whether the last attempt brought usage below the
	// resume threshold.
	reclaimCleared bool
	// held is what each key's last execution reported holding, and reserved is
	// the sum claimed by keyed work now running. See RunKeyedBefore.
	held     map[string]int64
	reserved int64
	// reserve is the memory a heavy class claims at admission, and peak is what
	// its last execution measurably added. See headroom.go.
	reserve map[Class]int64
	peak    map[Class]int64
	// reserveFn raises a class's reserve to a size measured elsewhere.
	reserveFn map[Class]func() int64
	// heavyBase and heavyProjected are the used memory at the running heavy
	// phase's admission and its projection; heavyPeak is the most it has added.
	heavyBase, heavyProjected, heavyPeak int64
	heavyID                              uint64
	// heavyChecked marks a phase that passed CheckHeadroom, so it builds
	// something. heavyDraining is set while it waits for light work to finish
	// so that its replacement fits; light work is not admitted meanwhile.
	heavyChecked, heavyDraining, heavyLost bool
	// drainFloor is what a build that lost its drain needs. It applies to the
	// next phase of the class only: that phase clears it unless it loses too.
	drainFloor map[Class]int64
	// pressureCancelled holds the leases the cancel mark has already cancelled.
	pressureCancelled map[uint64]struct{}
	// drainMax bounds how long a heavy phase waits for light work to finish.
	drainMax, buildReserve time.Duration
	// lightPending is the allowance of light work admitted since the last
	// sample, which that sample cannot show yet.
	lightPending int64
}

func New(read func() (Sample, error)) *Controller {
	return &Controller{read: read, now: time.Now, active: map[uint64]context.CancelCauseFunc{},
		classes: map[Class]int{}, waiting: map[*waitTicket]Class{}, held: map[string]int64{},
		reserve: map[Class]int64{Graph: defaultGraphReserve, Correlate: defaultCorrelateReserve, Bulk: defaultBulkReserve},
		peak:    map[Class]int64{}, reserveFn: map[Class]func() int64{},
		pressureCancelled: map[uint64]struct{}{}, drainFloor: map[Class]int64{}, drainMax: drainMax, buildReserve: buildReserve,
		changed:       make(chan struct{}),
		reclaimMemory: debug.FreeOSMemory,
		status:        Status{State: "unknown", Reason: "resource telemetry has not been read"}}
}

func isHeavy(class Class) bool { return class == Graph || class == Correlate || class == Bulk }

// Monitor must be run under the caller's shutdown context and panic guard.
// Pressure cancels cooperative work only; native calls may finish before they
// observe cancellation. CheckHeadroom protects replacement allocation separately.
func (c *Controller) Monitor(ctx context.Context) {
	c.Refresh()
	c.reclaimIdle(ctx)
	previous := ""
	ticker := time.NewTicker(sampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Refresh()
			c.reclaimIdle(ctx)
			previous = logCapacityChange(ctx, c.Status(), previous)
		}
	}
}

// logCapacityChange logs when the state changes and returns the state to
// compare against next. The reason is not part of the comparison: while heavy
// phases wait on each other it alternates between drain messages every sample.
func logCapacityChange(ctx context.Context, s Status, previous string) string {
	if s.State == previous {
		return previous
	}
	log.FromContext(ctx).Info().Str("state", s.State).Str("reason", s.Reason).
		Int64("memory_limit_bytes", s.MemoryLimitBytes).Int64("memory_used_bytes", s.MemoryUsedBytes).
		Int64("required_free_bytes", s.RequiredFreeBytes).Int("sync_concurrency", s.SyncConcurrency).
		Int("enrich_concurrency", s.EnrichConcurrency).Msg("worker capacity changed")
	return s.State
}

// Refresh reads one sample and publishes it. Concurrent refreshes publish in
// the order they read (refreshMu): an older sample published after a newer
// one would put memory that was already freed back in the status, and a
// headroom check deciding on it would refuse work that fits.
func (c *Controller) Refresh() {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	sample, err := c.read()
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.notifyLocked()
	now := c.now()
	if err != nil || !sample.MemoryKnown {
		c.paused = true
		c.setLimited("unknown", "resource telemetry unavailable; work is waiting", now)
		return
	}
	c.status.ObservedAt = sample.At
	c.status.MemoryLimitBytes, c.status.MemoryUsedBytes = sample.MemoryLimit, sample.MemoryUsed
	c.status.CPUQuota = sample.CPUQuota
	c.lightPending = 0
	if c.heavy != "" {
		c.heavyPeak = max(c.heavyPeak, sample.MemoryUsed-c.heavyBase)
	}
	c.status.CPUKnown = false
	c.status.CPUUtilization = 0
	if sample.MemoryLimit <= 0 {
		c.paused = false
		c.status.State, c.status.Reason = "unmanaged", "no finite container memory limit; memory protection cannot be established"
	} else {
		if sample.MemoryUsed >= sample.MemoryLimit*pausePercent/100 {
			c.paused = true
			c.setLimited("throttled", "memory pressure; increase worker memory for more headroom", now)
		} else if sample.MemoryUsed <= sample.MemoryLimit*resumePercent/100 {
			c.paused = false
			c.reclaimed = false
		}
		if sample.MemoryUsed >= sample.MemoryLimit*cancelPercent/100 {
			// A heavy phase admitted beside light work is spared for one sample:
			// cancelling the light work frees memory without spending the heavy
			// phase's attempt. A light lease that was cancelled but has not
			// returned does not extend that; if pressure outlasts the cancel,
			// the next sample cancels the heavy phase too.
			spare := false
			if c.heavy != "" {
				for id := range c.active {
					if _, cancelled := c.pressureCancelled[id]; id != c.heavyID && !cancelled {
						spare = true
					}
				}
			}
			for id, cancel := range c.active {
				if spare && id == c.heavyID {
					continue
				}
				c.pressureCancelled[id] = struct{}{}
				cancel(fmt.Errorf("%w: %w: memory pressure", ErrDeferred, ErrNoHeadroom))
			}
		}
	}
	maxSync, maxEnrich := 20, 10
	if sample.CPUKnown && sample.CPUQuota > 0 {
		maxSync = max(1, int(math.Ceil(min(20, sample.CPUQuota*4))))
		maxEnrich = max(1, int(math.Ceil(min(10, sample.CPUQuota*2))))
		if c.tuneSample.CPUKnown && sample.At.After(c.tuneSample.At) && sample.CPUTime >= c.tuneSample.CPUTime && sample.CPUQuota == c.tuneSample.CPUQuota {
			c.status.CPUUtilization = (sample.CPUTime - c.tuneSample.CPUTime).Seconds() / sample.At.Sub(c.tuneSample.At).Seconds() / sample.CPUQuota
			c.status.CPUKnown = true
		}
	}
	if c.status.SyncConcurrency == 0 {
		c.status.SyncConcurrency, c.status.EnrichConcurrency = maxSync, maxEnrich
	}
	if now.Sub(c.lastTune) >= 5*time.Second {
		if c.status.CPUKnown && c.status.CPUUtilization >= .9 {
			c.status.SyncConcurrency = max(1, c.status.SyncConcurrency/2)
			c.status.EnrichConcurrency = max(1, c.status.EnrichConcurrency/2)
		} else if sample.CPUKnown && c.status.CPUUtilization < .7 && !c.paused {
			c.status.SyncConcurrency = min(maxSync, c.status.SyncConcurrency+1)
			c.status.EnrichConcurrency = min(maxEnrich, c.status.EnrichConcurrency+1)
		}
		c.lastTune = now
		c.tuneSample = sample
	}
	c.status.SyncConcurrency = min(c.status.SyncConcurrency, maxSync)
	c.status.EnrichConcurrency = min(c.status.EnrichConcurrency, maxEnrich)
	c.capSync, c.capEnrich = maxSync, maxEnrich
	// A failed headroom check remains visible until a new build actually passes
	// that check; low idle memory alone is not evidence that the build can fit.
	if !c.paused && c.status.RequiredFreeBytes > 0 {
		c.setLimited("capacity_blocked", "graph replacement needs more memory headroom; increase worker memory to retry with more capacity", now)
	}
	if !c.paused && c.status.RequiredFreeBytes == 0 && sample.MemoryLimit > 0 && now.Sub(c.lastDeferred) > RetryAfter {
		if !sample.CPUKnown && (c.status.SyncConcurrency < maxSync || c.status.EnrichConcurrency < maxEnrich) {
			c.setLimited("throttled", "CPU telemetry unavailable; retaining conservative concurrency limits", now)
		} else if c.status.SyncConcurrency < maxSync || c.status.EnrichConcurrency < maxEnrich {
			c.setLimited("throttled", "CPU pressure; increase worker CPU for more concurrency", now)
		} else {
			c.status.State, c.status.Reason = "ready", "work admitted within configured capacity"
			if !c.lastOrdered.IsZero() && now.Sub(c.lastOrdered) <= RetryAfter {
				c.status.Reason = "work is waiting its turn behind earlier work; memory is not limiting; " + cpuPhrase(c.status.CPUKnown, "not limiting")
			}
			if !c.lastBusy.IsZero() && now.Sub(c.lastBusy) <= RetryAfter {
				c.status.State, c.status.Reason = "busy", busyReason+cpuPhrase(c.status.CPUKnown, "not saturated")
			}
			c.status.LimitedSince = time.Time{}
		}
	}
}

// busyReason begins the "busy" state's reason: slots full at their configured
// cap is queueing, not a constraint an operator has to act on. cpuPhrase ends it.
const busyReason = "every slot at the configured concurrency cap is in use; work waits its turn in process; memory is below the pressure mark and "

// cpuPhrase states CPU only as far as it was measured: with no utilization
// sample (no cgroup CPU quota, or no second sample yet) it says so, never
// that CPU is not limiting.
func cpuPhrase(known bool, measured string) string {
	if !known {
		return "CPU is not measured"
	}
	return "CPU is " + measured
}

// capFor is the configured concurrency cap of a light class: the limit
// before any CPU-pressure tuning.
func (c *Controller) capFor(class Class) int {
	if class == Sync {
		return c.capSync
	}
	return c.capEnrich
}

func (c *Controller) setLimited(state, reason string, now time.Time) {
	if c.status.LimitedSince.IsZero() {
		c.status.LimitedSince = now
	}
	c.status.State, c.status.Reason = state, reason
}

func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Waiting = len(c.waiting)
	if c.reclaiming {
		s.State, s.Reason = "throttled", "reclaiming unused Go memory before resuming work"
	}
	if s.ObservedAt.IsZero() || c.now().Sub(s.ObservedAt) > 2*time.Second {
		s.State, s.Reason = "unknown", "worker resource telemetry is stale"
	}
	return s
}

func (c *Controller) tryAcquire(ctx context.Context, class Class, ticket *waitTicket) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	deferWork := func(reason string, waitForSlot bool, cause refusalCause) (context.Context, func(), error) {
		switch cause {
		case causeOrdering:
			c.lastOrdered = now
		case causeSlots:
			c.lastBusy = now
			if c.status.State == "ready" {
				c.status.State, c.status.Reason = "busy", busyReason+cpuPhrase(c.status.CPUKnown, "not saturated")
			}
		default:
			c.lastDeferred = now
			if c.status.RequiredFreeBytes == 0 && !c.paused {
				c.setLimited("throttled", reason, now)
			}
		}
		return nil, nil, &deferral{reason: reason, waitForSlot: waitForSlot}
	}
	// An indivisible blocked graph must not keep the drain preference: sync and
	// correlation can still make progress between bounded graph retry probes.
	if c.status.RequiredFreeBytes > 0 && class == Graph && now.Sub(c.blockedAt) < time.Minute {
		return deferWork("previous graph allocation could not fit; waiting before retry", false, causeResource)
	}
	if _, exists := c.waiting[ticket]; !exists {
		c.waitOrder++
		ticket.order = c.waitOrder
		c.waiting[ticket] = class
	}
	if c.reclaiming {
		return deferWork("memory reclamation is still running", false, causeResource)
	}
	if c.paused || c.status.ObservedAt.IsZero() || now.Sub(c.status.ObservedAt) > 2*time.Second {
		return deferWork("resource pressure or unknown telemetry", false, causeResource)
	}
	if isHeavy(class) {
		if c.heavy != "" {
			return deferWork("another heavy phase is running", true, causeOrdering)
		}
		if class == Bulk {
			for other := range c.waiting {
				if other.priority {
					return deferWork("a graph build with nothing to serve is waiting", true, causeOrdering)
				}
			}
		}
		passFrom := c.firstPassableOrderLocked(ticket)
		for other := range c.waiting {
			if other.order < ticket.order && other.order < passFrom {
				return deferWork("earlier work is waiting before heavy phase", true, causeOrdering)
			}
		}
		if len(c.active) != 0 && !c.heavyFitsLocked(class) {
			return deferWork("draining active work: not enough memory headroom to run the heavy phase beside it", true, causeResource)
		}
		c.heavy = class
		c.heavyBase = c.status.MemoryUsedBytes
		c.heavyProjected = c.heavyBase + c.lightPending + c.reserveFor(class)
		c.heavyPeak, c.heavyChecked, c.heavyDraining, c.heavyLost = 0, false, false, false
	} else {
		if reason, cause := c.lightBlockedLocked(class, ticket); reason != "" {
			return deferWork(reason, true, cause)
		}
		limit := c.status.EnrichConcurrency
		if class == Sync {
			limit = c.status.SyncConcurrency
		}
		if c.classes[class] >= limit {
			// At the configured cap every slot is simply in use: the work waits
			// its turn in process. Only a limit tuned below the cap (CPU
			// pressure) is the worker throttling it.
			if limit >= c.capFor(class) {
				return deferWork("every "+string(class)+" slot is in use", true, causeSlots)
			}
			return deferWork("adaptive concurrency limit", true, causeResource)
		}
		if ticket.key != "" {
			claim := c.held[ticket.key]
			// Light waiters are otherwise unordered. Without this, keyed work
			// too large to share the reserve is admitted only at an instant when
			// nothing holds a claim, and smaller keyed work arriving later keeps
			// that instant from coming. Work that claims nothing is not held
			// back: it does not occupy the reserve.
			if claim > 0 {
				for other := range c.waiting {
					if other.reserveRefused && other.order < ticket.order {
						return deferWork("an earlier large sync is waiting for running syncs to release their results", true, causeResource)
					}
				}
			}
			if !c.reserveLocked(claim) {
				ticket.reserveRefused = true
				return deferWork("large syncs are running; waiting for their results to be released", true, causeResource)
			}
		}
		c.lightPending += allowanceFor(class)
	}
	delete(c.waiting, ticket)
	c.next++
	id := c.next
	workCtx, cancel := context.WithCancelCause(ctx)
	c.active[id] = cancel
	c.classes[class]++
	if isHeavy(class) {
		c.heavyID = id
		workCtx = context.WithValue(workCtx, heavyLeaseKey{}, c)
	}
	var claim *reservation
	if ticket.key != "" && !isHeavy(class) {
		claim = &reservation{c: c, id: id, key: ticket.key, bytes: c.held[ticket.key]}
		c.reserved += claim.bytes
		workCtx = context.WithValue(workCtx, reservationKey{}, claim)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			delete(c.active, id)
			delete(c.pressureCancelled, id)
			c.classes[class]--
			if claim != nil {
				c.reserved -= claim.bytes
			}
			if isHeavy(class) {
				c.heavy, c.heavyProjected, c.heavyDraining = "", 0, false
				// Only a phase that went on to build a replacement measures what
				// the class needs; one that skipped the rebuild says nothing. A
				// measured peak is kept for the process: it may only rise.
				if c.heavyChecked {
					c.peak[class] = max(c.peak[class], c.heavyPeak)
				}
				// The floor lasts for one more phase. One that skipped the
				// rebuild never reaches the headroom check that would clear it.
				if !c.heavyLost {
					delete(c.drainFloor, class)
				}
			}
			cancel(nil)
			c.notifyLocked()
		})
	}
	return workCtx, release, nil
}

// firstPassableOrderLocked is the order from which a priority ticket may pass
// earlier waiters: that of the first waiting Bulk ticket. Work queued after it
// is blocked behind it anyway. Without priority nothing is passable.
func (c *Controller) firstPassableOrderLocked(ticket *waitTicket) uint64 {
	passFrom := uint64(math.MaxUint64)
	if !ticket.priority {
		return passFrom
	}
	for other, class := range c.waiting {
		if class == Bulk && other.order < passFrom {
			passFrom = other.order
		}
	}
	return passFrom
}

// Run waits for admission until ctx ends, or until the latest start set with
// WithLatestStart.
func (c *Controller) Run(ctx context.Context, class Class, work func(context.Context) error) error {
	return c.RunBefore(ctx, class, LatestStart(ctx), work)
}

// RunBefore bounds admission separately from execution. A lease acquired at
// or after latestStart is returned without entering the callback.
func (c *Controller) RunBefore(ctx context.Context, class Class, latestStart time.Time, work func(context.Context) error) error {
	return c.runBefore(ctx, class, latestStart, "", work)
}

func (c *Controller) runBefore(ctx context.Context, class Class, latestStart time.Time, key string, work func(context.Context) error) error {
	waitCtx := ctx
	if !latestStart.IsZero() {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithDeadline(ctx, latestStart)
		defer cancel()
	}
	workCtx, release, err := c.awaitAdmission(waitCtx, ctx, class, key)
	if err != nil {
		return err
	}
	defer release()
	if err := waitCtx.Err(); err != nil {
		return c.countedAdmissionError(err)
	}
	if !latestStart.IsZero() && !time.Now().Before(latestStart) {
		return c.countedAdmissionError(context.DeadlineExceeded)
	}
	err = work(workCtx)
	if errors.Is(context.Cause(workCtx), ErrDeferred) {
		c.countDeferral()
		return context.Cause(workCtx)
	}
	if err == nil {
		return ctx.Err()
	}
	return err
}

// CheckHeadroom checks additional native allocations before entering calls that
// cannot be interrupted promptly. It does not claim to predict every allocation.
//
// A heavy phase that was admitted beside light work and then finds too little
// headroom does not fail: it stops further light admissions and waits for the
// light work to finish, then checks again. The wait ends after drainMax, or
// buildReserve before the phase's own deadline, with ErrDeferred alone, so the
// caller is retried without spending an attempt and light work resumes. Only a
// phase that is alone and still lacks headroom is refused with ErrNoHeadroom.
func (c *Controller) CheckHeadroom(ctx context.Context, additional int64) error {
	lease := ctx.Value(heavyLeaseKey{}) == c
	if lease {
		defer func() {
			c.mu.Lock()
			c.heavyDraining = false
			c.notifyLocked()
			c.mu.Unlock()
		}()
	}
	var drainUntil time.Time
	var drainStartUsed, lastUsed int64
	// loseDrain remembers what this build needed beside what it already held,
	// so the next admission of the class drains at admission instead of being
	// admitted beside the same light work to lose again.
	loseDrain := func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.drainFloor[c.heavy] = max(additional, 0) + max(0, lastUsed-c.heavyBase)
		c.heavyLost = true
	}
	for {
		if err := ctx.Err(); err != nil {
			if !drainUntil.IsZero() {
				loseDrain()
				return c.countedAdmissionError(err)
			}
			return err
		}
		c.Refresh()
		c.mu.Lock()
		limit, used := c.status.MemoryLimitBytes, c.status.MemoryUsedBytes
		lastUsed = used
		if c.status.State == "unknown" {
			c.status.Deferred++
			c.mu.Unlock()
			return fmt.Errorf("%w: native allocation headroom is unknown", ErrDeferred)
		}
		fits := limit <= 0 || (additional >= 0 && additional <= limit*pausePercent/100-used)
		if fits {
			if limit > 0 {
				c.status.RequiredFreeBytes = 0
			}
			if !drainUntil.IsZero() {
				// Only the memory the light work freed leaves the baseline; what
				// the build itself already holds stays in its measured peak. The check
				// failed at drainStartUsed and passes now, so usage has fallen.
				c.heavyBase -= drainStartUsed - used
				c.heavyPeak = max(0, used-c.heavyBase)
			}
			if lease {
				delete(c.drainFloor, c.heavy)
			}
			c.heavyChecked = lease || c.heavyChecked
			c.mu.Unlock()
			return nil
		}
		if lease && len(c.active) > 1 {
			if drainUntil.IsZero() {
				drainStartUsed = used
				drainUntil = time.Now().Add(c.drainMax)
				if deadline, ok := ctx.Deadline(); ok {
					drainUntil = minTime(drainUntil, deadline.Add(-c.buildReserve))
				}
			}
			wait := time.Until(drainUntil)
			if wait <= 0 {
				c.status.Deferred++
				c.mu.Unlock()
				loseDrain()
				return fmt.Errorf("%w: light work did not finish in time for the replacement to fit", ErrDeferred)
			}
			c.heavyDraining = true
			changed := c.changed
			c.mu.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
			case <-changed:
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		defer c.mu.Unlock()
		c.blockedAt = c.now()
		c.status.RequiredFreeBytes = max(additional, 0)
		c.setLimited("capacity_blocked", "graph replacement needs more memory headroom; increase worker memory to retry with more capacity", c.now())
		return fmt.Errorf("%w: %w: native replacement requires %d additional bytes", ErrDeferred, ErrNoHeadroom, additional)
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
