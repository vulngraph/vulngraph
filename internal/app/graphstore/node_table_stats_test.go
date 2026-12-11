package graphstore

import (
	"context"
	"fmt"
	"testing"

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
	stats, err := bulkSyncCopy(ctx, wc, assets, nil, newReachOverlay(nil), nil, true, nil, nil)
	require.NoError(t, err)
	require.Equal(t, int64(n+2), stats.nodeTableRows[NodeAsset], "assets plus the internet and secret-wildcard sentinels")
	require.Greater(t, stats.nodeTableRows[NodeAsset], int64(largeTableRows))
	require.Equal(t, int64(0), stats.nodeTableRows[NodePackage])
}

// Results are never marked incomplete because a node table is large.
func TestMultiHopResultsRemainCompleteForLargeTables(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	hl, err := svc.GraphHealth(ctx)
	require.NoError(t, err)
	_, known := hl.MultiHopMayBeIncomplete()
	require.False(t, known, "never built: unknown, not complete")

	assets, edges := reachFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	rows, ok := svc.NodeTableRows()
	require.True(t, ok)
	require.Equal(t, int64(2), rows[NodeIamRole])
	hl, err = svc.GraphHealth(ctx)
	require.NoError(t, err)
	incomplete, known := hl.MultiHopMayBeIncomplete()
	require.True(t, known)
	require.False(t, incomplete)
	res, err := svc.RunCypher(ctx, `MATCH (a:Asset)-[:HasRole]->(r:IamRole)-[:CanAssume]->(b:IamRole) RETURN b`, 100, 100)
	require.NoError(t, err)
	require.False(t, res.MultiHopMayBeIncomplete)

	// Exercise the application status with a large node table.
	svc.mu.Lock()
	svc.publishNodeTableRows(map[string]int64{NodeAsset: 10, NodePackage: largeTableRows + 7})
	svc.mu.Unlock()

	hl, err = svc.GraphHealth(ctx)
	require.NoError(t, err)
	incomplete, known = hl.MultiHopMayBeIncomplete()
	require.True(t, known)
	require.False(t, incomplete)
	require.Empty(t, hl.OversizedNodeTables)

	res, err = svc.RunCypher(ctx, `MATCH (a:Asset)-[:HasRole]->(r:IamRole)-[:CanAssume]->(b:IamRole) RETURN b`, 100, 100)
	require.NoError(t, err)
	require.False(t, res.MultiHopMayBeIncomplete, "raw Cypher")
	for _, name := range []string{"blast_radius_deep", "attack_path_internet_to_iam"} {
		named, nErr := svc.RunNamedQuery(ctx, name, nil)
		require.NoError(t, nErr, name)
		require.False(t, named.MultiHopMayBeIncomplete, name)
	}
	path, err := svc.RunNamedQuery(ctx, "attack_path_check", map[string]string{"src_id": "lb-a", "dst_id": "role-2"})
	require.NoError(t, err)
	require.False(t, path.MultiHopMayBeIncomplete, "attack_path_check")
	blast, err := svc.RunNamedQuery(ctx, "blast_radius", map[string]string{"id": "lb-a"})
	require.NoError(t, err)
	require.False(t, blast.MultiHopMayBeIncomplete, "the hop-by-hop walk is not affected")
}
