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
)

// refusalCause says why a refusal waits, so that status reports a limit only
// when something is actually limited.
type refusalCause int

const (
	// causeResource is memory, CPU or telemetry: the worker is limiting work.
	causeResource refusalCause = iota
	// causeOrdering is a turn behind earlier tickets with nothing limited.
	causeOrdering
)

// SetReserve sets the memory a heavy class claims at admission until one of its
// phases has been measured. Values that are not positive are ignored.
func (c *Controller) SetReserve(class Class, bytes int64) {
	if !isHeavy(class) || bytes <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reserve[class] = bytes
}

// reserveFor is the larger of the configured reserve and what the class's last
// phase measurably added, so a measurement can only make admission stricter.
func (c *Controller) reserveFor(class Class) int64 {
	return max(c.reserve[class], c.peak[class])
}

// headroomLocked is the memory left below the pause mark. A running heavy phase
// counts at its projected size until measured usage passes it. It is only known
// with a finite limit; callers have already refused stale telemetry.
func (c *Controller) headroomLocked() (int64, bool) {
	limit := c.status.MemoryLimitBytes
	if limit <= 0 {
		return 0, false
	}
	used := c.status.MemoryUsedBytes
	if c.heavy != "" {
		used = max(used, c.heavyProjected)
	}
	return limit*pausePercent/100 - used - c.lightPending, true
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
func (c *Controller) lightBlockedLocked(ticket *waitTicket) (string, refusalCause) {
	room, known := c.headroomLocked()
	if c.heavy != "" {
		if !known {
			return "a heavy phase is running and there is no memory limit to measure headroom against", causeResource
		}
		if room < lightAllowance {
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
	if room < need+lightAllowance {
		return "waiting for memory headroom so an earlier heavy phase can start", causeResource
	}
	return "", causeOrdering
}

func (c *Controller) countDeferral() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Deferred++
}
