package jobs

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
)

// A collector stamps an asset's first-seen time when collection starts, and
// the sync writes its row within the job timeout. asset.FirstSeenInsertMargin
// must cover that, or a correlation sweep whose view was taken before the row
// landed would be read as having evaluated it, and its empty blast walk and
// unreached node as measured.
func TestFirstSeenMarginCoversSyncTimeout(t *testing.T) {
	require.GreaterOrEqual(t, asset.FirstSeenInsertMargin, syncJobTimeout)
}

// A finding unmeasured only for want of a current correlation sweep retries
// at sweepOutageRetryAfter, not every 30 minutes: during an outage the retry
// measures nothing and re-enriches and re-decides the whole estate. Any other
// unmeasured source keeps the short retry.
func TestCacheStamp_SweepOutageBacksOff(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	w := &EnrichWorker{now: func() time.Time { return now }}
	retryAt := func(score enrich.Score) time.Duration {
		return w.cacheStamp("f-1", score).Add(w.backstopFor("f-1")).Sub(now)
	}
	require.Equal(t, w.backstopFor("f-1"), retryAt(enrich.Score{}), "a measured score rides its backstop")
	require.Equal(t, unmeasuredRetryAfter, retryAt(enrich.Score{Unmeasured: []string{"epss"}}))
	require.Equal(t, sweepOutageRetryAfter, retryAt(enrich.Score{Unmeasured: []string{"blast_radius"}, AwaitingSweep: []string{"blast_radius"}}))
	require.Equal(t, unmeasuredRetryAfter, retryAt(enrich.Score{Unmeasured: []string{"blast_radius", "epss"}, AwaitingSweep: []string{"blast_radius"}}),
		"another unmeasured source keeps the short retry")
	require.Greater(t, sweepOutageRetryAfter, unmeasuredRetryAfter)
}
