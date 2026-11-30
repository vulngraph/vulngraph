package finding

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// The overview summary aggregates the whole current corpus, so its cost grows
// with the estate and with concurrent ingestion. Serving every dashboard
// request with its own scan makes read latency depend on both, and N viewers
// run N scans. One shared computation per source bounds that load; a recent
// result answers requests while the next one runs.
//
// A served snapshot always carries ComputedAt. It is never presented as
// current: past summaryMaxStale it is withheld and the request fails instead.
const (
	// summaryFreshFor is how long a snapshot answers requests without a new scan.
	summaryFreshFor = 15 * time.Second
	// summaryWaitFor is how long a request waits for a running scan before it
	// accepts an older snapshot.
	summaryWaitFor = 2 * time.Second
	// summaryMaxStale is the oldest snapshot a request may receive.
	summaryMaxStale = 5 * time.Minute
	// summaryRefreshTimeout bounds one shared scan. The repository applies its
	// own shorter query deadline; this covers admission in the client layer.
	summaryRefreshTimeout = 30 * time.Second
	// summarySnapshotSources bounds retained snapshots. Source comes from a
	// query parameter, so the key space is not trusted to be small.
	summarySnapshotSources = 256
)

// summarySnapshots is usable as a zero value. Retained Summary maps are shared
// with every reader and must not be mutated after they are stored.
type summarySnapshots struct {
	mu      sync.Mutex
	entries map[string]Summary
	refresh singleflight.Group
	now     func() time.Time
}

func (c *summarySnapshots) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// lookup reports the retained snapshot for source and whether a new one may be
// retained when none exists.
func (c *summarySnapshots) lookup(source string) (Summary, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sum, ok := c.entries[source]
	return sum, ok, ok || len(c.entries) < summarySnapshotSources
}

func (c *summarySnapshots) store(source string, sum Summary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]Summary{}
	}
	c.entries[source] = sum
}

// get returns a snapshot no older than summaryMaxStale, or an error. load runs
// at most once at a time per source.
func (c *summarySnapshots) get(ctx context.Context, source string, load func(context.Context) (Summary, error)) (Summary, error) {
	cached, ok, retain := c.lookup(source)
	age := c.clock().Sub(cached.ComputedAt)
	if ok && age < summaryFreshFor {
		return cached, nil
	}
	if !retain {
		started := c.clock()
		sum, err := load(ctx)
		if err != nil {
			return Summary{}, err
		}
		sum.ComputedAt = started
		return sum, nil
	}
	done := c.refresh.DoChan(source, func() (result any, err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("summary refresh panicked: %v", p)
			}
		}()
		// Every waiter shares this scan, so one caller's cancellation must not
		// fail the others. The timeout still bounds it.
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), summaryRefreshTimeout)
		defer cancel()
		// Stamp the start: the counts reflect storage no later than this.
		started := c.clock()
		sum, err := load(loadCtx)
		if err != nil {
			return Summary{}, err
		}
		sum.ComputedAt = started
		c.store(source, sum)
		return sum, nil
	})
	usable := ok && age < summaryMaxStale
	var fallback <-chan time.Time
	if usable {
		timer := time.NewTimer(summaryWaitFor)
		defer timer.Stop()
		fallback = timer.C
	}
	select {
	case res := <-done:
		if res.Err == nil {
			return res.Val.(Summary), nil
		}
		if usable {
			log.FromContext(ctx).Warn().Err(res.Err).Dur("snapshot_age", age).
				Msg("finding summary refresh failed; serving the previous snapshot")
			return cached, nil
		}
		return Summary{}, res.Err
	case <-fallback:
		return cached, nil
	case <-ctx.Done():
		if usable {
			return cached, nil
		}
		return Summary{}, ctx.Err()
	}
}
