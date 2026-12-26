package enrichwork

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Routine work must leave part of every shard to fresh changes, or a
// re-enrichment backlog refuses the admission of a finding that just changed.
func TestShardLimitsReserveCapacityForFreshChanges(t *testing.T) {
	rows, bytes := shardLimits(1)
	require.Equal(t, int32(maxShardRows), rows)
	require.Equal(t, int32(maxShardBytes), bytes)
	for _, priority := range []int{2, 3, 4} {
		rows, bytes := shardLimits(priority)
		require.Less(t, rows, int32(maxShardRows))
		require.Less(t, bytes, int32(maxShardBytes))
		require.GreaterOrEqual(t, rows, int32(PageRows), "routine work must still admit a whole page")
	}
}

// The backlog's age runs from the oldest first admission anywhere, not from
// the newest row or an average: one row waiting an hour is an hour of lag.
func TestBacklogAgeIsTheOldestAdmission(t *testing.T) {
	read := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	b := newBacklog([]ShardBacklog{
		shardBacklog(3, 10, read.Add(-2*time.Minute), read),
		shardBacklog(7, 1, read.Add(-time.Hour), read),
		shardBacklog(9, 400, read.Add(-5*time.Second), read),
	})
	require.Equal(t, int64(411), b.Rows)
	require.Equal(t, time.Hour, b.OldestAge)
	require.Equal(t, 2*time.Minute, b.Shards[0].OldestAge)
	require.Equal(t, time.Hour, b.Shards[1].OldestAge)

	require.Zero(t, shardBacklog(1, 1, read.Add(time.Second), read).OldestAge, "an admission after the read is clamped, never negative")

	empty := newBacklog(nil)
	require.Zero(t, empty.Rows)
	require.Zero(t, empty.OldestAge)
}
