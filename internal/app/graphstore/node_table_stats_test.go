package graphstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// largeTableRows is a node table size past any small-table fast path.
const largeTableRows = 131072

// The count is the engine's own, sentinels included: the loader's sentinel
// rows are counted alongside the assets.
func TestBulkSyncCopy_CountsNodeTablesFromTheEngine(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large node table")
	}
	ctx := context.Background()
	_, wc := openTestDB(t)

	n := largeTableRows - 1
	assets := make([]asset.Asset, n)
	for i := range assets {
		assets[i] = asset.Asset{ID: fmt.Sprintf("lb-%06d", i), Name: "lb", Type: "load_balancer", Provider: "aws"}
	}
	stats, err := bulkSyncCopy(ctx, wc, assets, nil, newReachOverlay(nil, nil, time.Time{}), nil, true, nil, nil)
	require.NoError(t, err)
	require.Equal(t, int64(n+2), stats.nodeTableRows[NodeAsset], "assets plus the internet and secret-wildcard sentinels")
	require.Greater(t, stats.nodeTableRows[NodeAsset], int64(largeTableRows))
	require.Equal(t, int64(0), stats.nodeTableRows[NodePackage])
}
