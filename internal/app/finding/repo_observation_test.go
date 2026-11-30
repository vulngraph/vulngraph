package finding

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFindingObservationHistoryBatchesBoundRowsAndBytes(t *testing.T) {
	for _, width := range []int{4, 4096} {
		n := 10137
		if width > 4 {
			n = 601
		}
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("%d-%s", i, strings.Repeat("'\\", width/2))
		}
		ids = append(ids, ids...)
		batches, err := observationHistoryBatches(ids)
		require.NoError(t, err)
		if width == 4 {
			require.Len(t, batches, 2, "narrow IDs should not fall back to 500-row SQL batches")
		} else {
			require.Len(t, batches, 3, "long IDs are split by the raw byte budget")
		}
		seen := make(map[string]bool)
		for _, batch := range batches {
			require.LessOrEqual(t, len(batch), observationHistoryBatchRows)
			bytes := 0
			for _, id := range batch {
				require.False(t, seen[id])
				seen[id] = true
				bytes += len(id)
			}
			require.LessOrEqual(t, bytes, 1<<20)
		}
		require.Len(t, seen, n)
	}
	ids := make([]string, 501)
	ids[500] = strings.Repeat("x", (32<<10)+1)
	_, err := observationHistoryBatches(ids)
	require.Error(t, err)
}
