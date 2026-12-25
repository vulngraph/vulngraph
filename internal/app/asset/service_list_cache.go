package asset

import (
	"sync"
	"time"
)

// rankCacheTTL is how long a ranking serves the pages after the one that
// read it. Paging through a ranked order asks for the same ranking per page;
// a finding scored meanwhile reaches the order within this.
const rankCacheTTL = 30 * time.Second

// rankCacheEntries bounds the rankings kept: one per finding selection and
// order the page has been asked for recently.
const rankCacheEntries = 32

type rankKey struct {
	sel   RiskSelect
	scope RankScope
	by    RankedSort
}

type rankEntry struct {
	ranked []RankedRisk
	at     time.Time
}

// rankCache keeps the finding store's recent rankings, so a page and the
// pages after it are cut from one read. The zero value is ready.
type rankCache struct {
	mu      sync.Mutex
	entries map[rankKey]rankEntry
}

func (c *rankCache) get(sel RiskSelect, scope RankScope, by RankedSort, now time.Time) ([]RankedRisk, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[rankKey{sel, scope, by}]
	if !ok || now.Sub(e.at) >= rankCacheTTL {
		return nil, false
	}
	return e.ranked, true
}

func (c *rankCache) put(sel RiskSelect, scope RankScope, by RankedSort, ranked []RankedRisk, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[rankKey]rankEntry{}
	}
	for k, e := range c.entries {
		if now.Sub(e.at) >= rankCacheTTL {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= rankCacheEntries {
		var oldest rankKey
		var at time.Time
		for k, e := range c.entries {
			if at.IsZero() || e.at.Before(at) {
				oldest, at = k, e.at
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[rankKey{sel, scope, by}] = rankEntry{ranked: ranked, at: now}
}
