package worklimit

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

const reclaimInterval = time.Minute

// Pausing allocations can leave unreachable Go objects and idle heap pages
// resident until the runtime's background collection/scavenging catches up.
// Reclaim only after every admitted callback actually returns. One attempt per
// pressure episode, and a minimum interval across episodes, bound repeated GC
// when the pressure instead comes from live data, native memory or file cache.
func (c *Controller) reclaimIdle(ctx context.Context) {
	c.mu.Lock()
	now := c.now()
	if ctx.Err() != nil || c.reclaimMemory == nil || !c.paused || c.reclaiming || c.reclaimed ||
		len(c.active) != 0 || c.status.State == "unknown" || c.status.MemoryLimitBytes <= 0 ||
		c.status.ObservedAt.IsZero() || now.Sub(c.status.ObservedAt) > 2*time.Second ||
		c.status.MemoryUsedBytes <= c.status.MemoryLimitBytes*resumePercent/100 ||
		(!c.lastReclaim.IsZero() && now.Sub(c.lastReclaim) < reclaimInterval) {
		c.mu.Unlock()
		return
	}
	c.reclaiming, c.reclaimed, c.lastReclaim = true, true, now
	before, reclaim := c.status.MemoryUsedBytes, c.reclaimMemory
	c.mu.Unlock()

	started := time.Now()
	func() {
		// FreeOSMemory is synchronous and cannot be canceled. Keep admission
		// closed until it returns, even if shutdown or another Refresh occurs.
		defer func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.reclaiming = false
			c.notifyLocked()
		}()
		reclaim()
	}()
	c.Refresh()
	s := c.Status()
	log.FromContext(ctx).Info().Dur("elapsed", time.Since(started)).
		Int64("memory_used_before_bytes", before).Int64("memory_used_after_bytes", s.MemoryUsedBytes).
		Msg("worker capacity: idle Go memory reclamation completed")
}
