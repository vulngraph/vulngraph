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
)

// Controller is process-local: one instance must be shared by queues and graph
// startup/recovery paths. Heavy phases drain earlier work before starting.
// This is deliberately conservative; larger containers do not silently permit
// overlapping full graph replacements and correlation indexes.
type Controller struct {
	mu            sync.Mutex
	read          func() (Sample, error)
	now           func() time.Time
	status        Status
	paused        bool
	active        map[uint64]context.CancelCauseFunc
	classes       map[Class]int
	waiting       map[*waitTicket]Class
	next          uint64
	heavy         Class
	blockedAt     time.Time
	lastTune      time.Time
	tuneSample    Sample
	waitOrder     uint64
	lastDeferred  time.Time
	changed       chan struct{}
	reclaimMemory func()
	reclaiming    bool
	reclaimed     bool
	lastReclaim   time.Time
	// reclaimCleared reports whether the last attempt brought usage below the
	// resume threshold.
	reclaimCleared bool
	// held is what each key's last execution reported holding, and reserved is
	// the sum claimed by keyed work now running. See RunKeyedBefore.
	held     map[string]int64
	reserved int64
}

func New(read func() (Sample, error)) *Controller {
	return &Controller{read: read, now: time.Now, active: map[uint64]context.CancelCauseFunc{},
		classes: map[Class]int{}, waiting: map[*waitTicket]Class{}, held: map[string]int64{},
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

func (c *Controller) Refresh() {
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
			for _, cancel := range c.active {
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
			c.status.LimitedSince = time.Time{}
		}
	}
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
	deferWork := func(reason string, waitForSlot bool) (context.Context, func(), error) {
		c.status.Deferred++
		c.lastDeferred = now
		if c.status.RequiredFreeBytes == 0 && !c.paused {
			c.setLimited("throttled", reason, now)
		}
		return nil, nil, &deferral{reason: reason, waitForSlot: waitForSlot}
	}
	// An indivisible blocked graph must not keep the drain preference: sync and
	// correlation can still make progress between bounded graph retry probes.
	if c.status.RequiredFreeBytes > 0 && class == Graph && now.Sub(c.blockedAt) < time.Minute {
		return deferWork("previous graph allocation could not fit; waiting before retry", false)
	}
	if _, exists := c.waiting[ticket]; !exists {
		c.waitOrder++
		ticket.order = c.waitOrder
		c.waiting[ticket] = class
	}
	if c.reclaiming {
		return deferWork("memory reclamation is still running", false)
	}
	if c.paused || c.status.ObservedAt.IsZero() || now.Sub(c.status.ObservedAt) > 2*time.Second {
		return deferWork("resource pressure or unknown telemetry", false)
	}
	if c.heavy != "" {
		return deferWork("a heavy phase is active", true)
	}
	if isHeavy(class) {
		if len(c.active) != 0 {
			return deferWork("draining active work before heavy phase", true)
		}
		if class == Bulk {
			for other := range c.waiting {
				if other.priority {
					return deferWork("a graph build with nothing to serve is waiting", true)
				}
			}
		}
		passFrom := c.firstPassableOrderLocked(ticket)
		for other := range c.waiting {
			if other.order < ticket.order && other.order < passFrom {
				return deferWork("earlier work is waiting before heavy phase", true)
			}
		}
		c.heavy = class
	} else {
		// Only the finite light cohort already waiting before a heavy ticket
		// may enter. Later light arrivals cannot keep that heavy job draining.
		for other, otherClass := range c.waiting {
			if isHeavy(otherClass) && other.order < ticket.order {
				return deferWork("draining for an earlier heavy phase", true)
			}
		}
		limit := c.status.EnrichConcurrency
		if class == Sync {
			limit = c.status.SyncConcurrency
		}
		if c.classes[class] >= limit {
			return deferWork("adaptive concurrency limit", true)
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
						return deferWork("an earlier large sync is waiting for running syncs to release their results", true)
					}
				}
			}
			if !c.reserveLocked(claim) {
				ticket.reserveRefused = true
				return deferWork("large syncs are running; waiting for their results to be released", true)
			}
		}
	}
	delete(c.waiting, ticket)
	c.next++
	id := c.next
	workCtx, cancel := context.WithCancelCause(ctx)
	c.active[id] = cancel
	c.classes[class]++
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
			c.classes[class]--
			if claim != nil {
				c.reserved -= claim.bytes
			}
			if isHeavy(class) {
				c.heavy = ""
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
		return admissionError(err)
	}
	if !latestStart.IsZero() && !time.Now().Before(latestStart) {
		return admissionError(context.DeadlineExceeded)
	}
	err = work(workCtx)
	if errors.Is(context.Cause(workCtx), ErrDeferred) {
		return context.Cause(workCtx)
	}
	if err == nil {
		return ctx.Err()
	}
	return err
}

// CheckHeadroom checks additional native allocations before entering calls that
// cannot be interrupted promptly. It does not claim to predict every allocation.
func (c *Controller) CheckHeadroom(ctx context.Context, additional int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.Refresh()
	c.mu.Lock()
	defer c.mu.Unlock()
	limit, used := c.status.MemoryLimitBytes, c.status.MemoryUsedBytes
	if c.status.State == "unknown" {
		return fmt.Errorf("%w: native allocation headroom is unknown", ErrDeferred)
	}
	if limit <= 0 {
		return nil // Explicitly unlimited: status remains unmanaged, never protected.
	}
	if additional < 0 || additional > limit*pausePercent/100-used {
		c.blockedAt = c.now()
		c.status.RequiredFreeBytes = max(additional, 0)
		c.setLimited("capacity_blocked", "graph replacement needs more memory headroom; increase worker memory to retry with more capacity", c.now())
		return fmt.Errorf("%w: %w: native replacement requires %d additional bytes", ErrDeferred, ErrNoHeadroom, additional)
	}
	c.status.RequiredFreeBytes = 0
	return nil
}
