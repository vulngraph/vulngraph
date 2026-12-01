package worklimit

import (
	"context"
	"time"
)

// syncReservePercent is the share of the container memory limit that the
// results held by running syncs may claim together.
//
// A sync holds its collector's whole result until it finishes. Syncing a
// million assets on a 16 GiB worker, 14 connectors of about 350,000 findings
// each were admitted together: roughly 5.5 GiB of live results, which the
// collector's garbage allowance and the graph's own memory carried past the
// 80% pause threshold within seconds, after which those syncs took 20 to 43
// seconds each. A quarter of the limit leaves room for that allowance and for
// the worker's baseline below the resume threshold.
const syncReservePercent = 25

// reservation is one admitted execution's claim, updated when the work reports
// what it actually holds.
type reservation struct {
	c     *Controller
	id    uint64
	key   string
	bytes int64
}

type reservationKey struct{}

// RunKeyedBefore is RunBefore for work whose memory use repeats per key (one
// connector's sync). The controller remembers what the key's last execution
// reported through ObserveHeld and admits the next one only while the claims of
// running keyed work fit the reserve. A key it has never seen claims nothing:
// unknown work is limited by count alone, as RunBefore limits it, until it
// reports. One keyed execution is always admitted when no other holds a claim,
// so work larger than the whole reserve still runs, alone.
//
// The memory is process state. After a restart every key is unknown again.
func (c *Controller) RunKeyedBefore(ctx context.Context, class Class, latestStart time.Time, key string, work func(context.Context) error) error {
	return c.runBefore(ctx, class, latestStart, key, work)
}

// ObserveHeld reports how many bytes the work running under ctx holds. It
// replaces the claim made at admission and is what the key's next execution
// will claim. A context that is not keyed work is ignored.
func ObserveHeld(ctx context.Context, bytes int64) {
	r, ok := ctx.Value(reservationKey{}).(*reservation)
	if !ok || bytes < 0 {
		return
	}
	c := r.c
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held[r.key] = bytes
	if _, active := c.active[r.id]; !active {
		return
	}
	c.reserved += bytes - r.bytes
	r.bytes = bytes
	// A smaller claim may let a waiter in.
	c.notifyLocked()
}

// reserveLocked reports whether keyed work claiming bytes may start now.
func (c *Controller) reserveLocked(bytes int64) bool {
	limit := c.status.MemoryLimitBytes
	if bytes <= 0 || limit <= 0 || c.reserved == 0 {
		return true
	}
	return c.reserved+bytes <= limit*syncReservePercent/100
}
