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
// pressure episode bounds repeated GC when the pressure comes from live data,
// native memory or file cache. The minimum interval across episodes applies
// only after an attempt that did not clear the pressure: one that did has shown
// the memory was collectable, and making the next episode wait the interval
// leaves a worker with nothing running closed for most of each minute. On a
// 16 GiB worker syncing a million assets, 7 GiB of unreachable heap sat for 40
// to 50 seconds per episode, seven times in one sync cycle.
func (c *Controller) reclaimIdle(ctx context.Context) {
	c.mu.Lock()
	now := c.now()
	if ctx.Err() != nil || c.reclaimMemory == nil || !c.paused || c.reclaiming || c.reclaimed ||
		len(c.active) != 0 || c.status.State == "unknown" || c.status.MemoryLimitBytes <= 0 ||
		c.status.ObservedAt.IsZero() || now.Sub(c.status.ObservedAt) > 2*time.Second ||
		c.status.MemoryUsedBytes <= c.status.MemoryLimitBytes*resumePercent/100 ||
		(!c.lastReclaim.IsZero() && !c.reclaimCleared && now.Sub(c.lastReclaim) < reclaimInterval) {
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
	c.mu.Lock()
	c.reclaimCleared = s.MemoryLimitBytes > 0 && s.MemoryUsedBytes <= s.MemoryLimitBytes*resumePercent/100
	c.mu.Unlock()
	log.FromContext(ctx).Info().Dur("elapsed", time.Since(started)).
		Int64("memory_used_before_bytes", before).Int64("memory_used_after_bytes", s.MemoryUsedBytes).
		Msg("worker capacity: idle Go memory reclamation completed")
}
