package worklimit

// Heavy phases run beside light work when measured headroom covers them.
// Reservations are estimates, not allocator limits: the pause and cancel marks
// still catch work that holds more than it reserved.
const (
	mib = int64(1) << 20
	// Defaults until a heavy phase has been measured, or SetReserve replaces them.
	defaultGraphReserve     = 1280 * mib
	defaultCorrelateReserve = 512 * mib
	defaultBulkReserve      = 512 * mib
	// lightAllowance is what one admitted light execution may add before the
	// next memory sample shows it.
	lightAllowance = 64 * mib
	// decideAllowance is lightAllowance for a Decide execution: a finding, a
	// context pack and one model reply.
	decideAllowance = 16 * mib
)

// allowanceFor is what one admitted execution of a light class may add before
// the next sample shows it.
func allowanceFor(class Class) int64 {
	if class == Decide {
		return decideAllowance
	}
	return lightAllowance
}

// refusalCause says why a refusal waits, so that status reports a limit only
// when something is actually limited.
type refusalCause int

const (
	// causeResource is memory, CPU or telemetry: the worker is limiting work.
	causeResource refusalCause = iota
	// causeOrdering is a turn behind earlier tickets with nothing limited.
	causeOrdering
	// causeSlots is every slot of the class in use at its configured cap: the
	// worker is busy, not limiting. Only a limit tuned below that cap is a
	// throttle.
	causeSlots
)

// heavyLeaseKey marks the context of a running heavy phase.
type heavyLeaseKey struct{}

// SetReserve sets the memory a heavy class claims at admission, at least.
// Values that are not positive are ignored.
func (c *Controller) SetReserve(class Class, bytes int64) {
	if !isHeavy(class) || bytes <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reserve[class] = bytes
}

// SetReserveFunc adds a live lower bound for a heavy class's reservation, read
// at each admission, for a class whose size is known elsewhere (the graph's
// measured size). It must not block or call back into the controller.
func (c *Controller) SetReserveFunc(class Class, size func() int64) {
	if !isHeavy(class) || size == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reserveFn[class] = size
}

// reserveFor is the largest of the configured reserve, the live size and what
// the class measurably added while building. A measurement only ever rises, and
// only a phase that built something records one, so a phase that skipped its
// rebuild cannot make admission looser. A build that lost its drain raises the
// reserve to what it needed for the next phase of the class, so that admission
// drains instead of repeating the loss.
func (c *Controller) reserveFor(class Class) int64 {
	r := max(c.reserve[class], c.peak[class], c.drainFloor[class])
	if fn := c.reserveFn[class]; fn != nil {
		r = max(r, fn())
	}
	return r
}

// headroomLocked is the memory left below the pause mark. A running heavy phase
// counts at its projected size until measured usage passes it. It is only known
// with a finite limit; callers have already refused stale telemetry. Claims of
// running keyed work are charged in full, so a sync that last held 800 MiB is
// not taken for a 64 MiB one; once its results are allocated they count twice,
// which errs towards waiting.
func (c *Controller) headroomLocked() (int64, bool) {
	limit := c.status.MemoryLimitBytes
	if limit <= 0 {
		return 0, false
	}
	used := c.status.MemoryUsedBytes
	if c.heavy != "" {
		used = max(used, c.heavyProjected)
	}
	return limit*pausePercent/100 - used - c.lightPending - c.reserved, true
}

// heavyFitsLocked reports whether class can start beside the work now running.
func (c *Controller) heavyFitsLocked(class Class) bool {
	room, known := c.headroomLocked()
	return known && room >= c.reserveFor(class)+lightAllowance
}

// lightBlockedLocked returns why a light ticket must wait, or "" when it may
// proceed to the concurrency checks. Light work waits for a running heavy phase
// only when headroom is short, and for an earlier waiting heavy phase only when
// admitting it would take the memory that phase needs. Later arrivals therefore
// cannot keep a heavy ticket draining, and cannot be held while memory is spare.
func (c *Controller) lightBlockedLocked(class Class, ticket *waitTicket) (string, refusalCause) {
	room, known := c.headroomLocked()
	allowance := allowanceFor(class)
	if c.heavy != "" {
		if c.heavyDraining {
			return "the running heavy phase is waiting for light work to finish so its replacement fits", causeResource
		}
		if !known {
			return "a heavy phase is running and there is no memory limit to measure headroom against", causeResource
		}
		if room < allowance {
			return "memory headroom is reserved for the running heavy phase", causeResource
		}
		return "", causeOrdering
	}
	var need int64
	for other, class := range c.waiting {
		if isHeavy(class) && other.order < ticket.order {
			need = max(need, c.reserveFor(class))
		}
	}
	if need == 0 {
		return "", causeOrdering
	}
	if !known {
		return "waiting for an earlier heavy phase; there is no memory limit to measure headroom against", causeResource
	}
	if room < need+allowance {
		return "waiting for memory headroom so an earlier heavy phase can start", causeResource
	}
	return "", causeOrdering
}

func (c *Controller) countDeferral() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Deferred++
}
