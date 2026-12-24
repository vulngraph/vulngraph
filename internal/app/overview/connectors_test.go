package overview

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// healthBuckets are the section's per-health counts, in one place so the
// test below sees a bucket the moment it is added.
func healthBuckets(s ConnectorsSection) []int {
	return []int{s.SyncOK, s.InProgress, s.Partial, s.Stale, s.Pending, s.Errored, s.Interrupted}
}

// Every health an enabled connector can have lands in exactly one bucket, and
// no two healths share one, so the buckets sum to Enabled. A Health added to
// connector.Healths without a bucket fails here instead of vanishing from the
// overview (an errored connector once did: enabled 10, buckets summing to 9).
func TestConnectorsSection_EveryHealthHasABucket(t *testing.T) {
	used := map[int]connector.Health{}
	for _, h := range connector.Healths {
		if h == connector.HealthDisabled {
			continue
		}
		var sec ConnectorsSection
		sec.countHealth(h)
		bucket, total := -1, 0
		for i, n := range healthBuckets(sec) {
			total += n
			if n > 0 {
				bucket = i
			}
		}
		require.Equalf(t, 1, total, "health %q is counted in %d buckets", h, total)
		prev, dup := used[bucket]
		require.Falsef(t, dup, "healths %q and %q share a bucket", prev, h)
		used[bucket] = h
	}
	require.Len(t, healthBuckets(ConnectorsSection{}), len(used), "a bucket no health fills")
}

// A disabled connector is in no bucket: it is not synced and not failing.
func TestConnectorsSection_DisabledIsInNoBucket(t *testing.T) {
	var sec ConnectorsSection
	sec.countHealth(connector.HealthDisabled)
	require.Equal(t, make([]int, len(healthBuckets(sec))), healthBuckets(sec))
}
