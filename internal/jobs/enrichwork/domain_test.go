package enrichwork

import (
	"testing"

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
