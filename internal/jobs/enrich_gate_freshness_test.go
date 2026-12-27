package jobs

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A cohort stamped at once (a logic re-score, a large sync) must not come
// due together a day later, and again every day after. Each finding's
// backstop is ENRICH_MAX_AGE moved by up to a quarter either way, fixed by
// its id: the same finding always gets the same one, every one stays within
// the bounds, and a cohort's returns spread over most of half a backstop.
func TestBackstopIsJitteredPerFinding(t *testing.T) {
	w := &EnrichWorker{maxAge: 24 * time.Hour}
	lo, hi := 18*time.Hour, 30*time.Hour
	var due []time.Duration
	for i := range 2000 {
		id := fmt.Sprintf("finding-%04d", i)
		b := w.backstopFor(id)
		require.Equal(t, b, w.backstopFor(id), "deterministic per finding")
		require.GreaterOrEqual(t, b, lo)
		require.LessOrEqual(t, b, hi)
		due = append(due, b)
	}
	slices.Sort(due)
	require.Greater(t, due[len(due)-1]-due[0], 11*time.Hour, "a cohort spreads over about half a backstop")
	// No hour of the 12-hour spread holds more than a sixth of the cohort.
	perHour := map[int]int{}
	for _, d := range due {
		perHour[int(d/time.Hour)]++
	}
	for h, n := range perHour {
		require.Less(t, n, len(due)/6, "hour %d holds %d of the cohort", h, n)
	}
	require.InDelta(t, float64(2*w.backstopFor("x")), float64((&EnrichWorker{maxAge: 48 * time.Hour}).backstopFor("x")), 2,
		"the jitter is a fraction of ENRICH_MAX_AGE")
}

// keyCache is a fake enrich cache that records RecordKey.
type keyCache struct {
	*fakeEnrichCache
	recorded map[string]enrichcache.Key
}

func (c *keyCache) RecordKey(_ context.Context, id string, k enrichcache.Key, _ string) error {
	c.recorded[id] = k
	return nil
}

// A cache row written before enrich_cache held keys matches every scope, so
// a scoped bump counts it stale while the change gate, which hashes the real
// key, skips it as fresh. The gate's skip records the key, once: the pass
// then sees the row current instead of walking it without converging. A row
// with its key, or one that is not fresh, records nothing.
func TestChangeGateSkipRecordsALegacyRowsKey(t *testing.T) {
	f := finding.Finding{ID: "legacy", Source: "cspm", CheckID: "c", Type: "misconfiguration", Severity: finding.SeverityHigh, Score: 40}
	cache := &keyCache{fakeEnrichCache: newFakeEnrichCache(), recorded: map[string]enrichcache.Key{}}
	w := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
	fresh := cachedFP(f, time.Minute)

	_, skip := w.prepareEnrichment(t.Context(), f, fresh, true, "")
	require.True(t, skip)
	require.Equal(t, map[string]enrichcache.Key{"legacy": keyOf(f)}, cache.recorded)

	cache.recorded = map[string]enrichcache.Key{}
	keyed := fresh
	keyed.Key = keyOf(f)
	_, skip = w.prepareEnrichment(t.Context(), f, keyed, true, "")
	require.True(t, skip)
	require.Empty(t, cache.recorded, "a row with its key is left alone")

	moved := f
	moved.Severity = finding.SeverityCritical
	_, skip = w.prepareEnrichment(t.Context(), moved, fresh, true, "")
	require.False(t, skip)
	require.Empty(t, cache.recorded, "a row re-scored now stores its key with the new verdict")
}
