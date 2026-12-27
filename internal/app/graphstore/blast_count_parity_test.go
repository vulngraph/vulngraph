package graphstore

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestBlastCountAdjacencyMatchesNative(t *testing.T) {
	assets, edges := blastFixture()
	// Duplicates, cycles, unloaded relationships and label-invalid edges must
	// not change the native traversal's meaning.
	edges = append(edges, edges[0], asset.Edge{SrcID: "role-2", DstID: "role-1", SrcType: "iam_role", DstType: "iam_role", EdgeType: "can_assume"},
		asset.Edge{SrcID: "lb-a", DstID: "role-2", EdgeType: "peered_with"},
		asset.Edge{SrcID: "lb-a", DstID: "role-2", EdgeType: "connected_via_sg"})
	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, assets, edges, nil))
	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))
	compared := 0
	for _, seed := range []string{"lb-a", "lb-c", "role-1", "missing"} {
		for _, depth := range []int{-1, 1, 2, 3, 5, 6} {
			want, err := blastRadiusCount(conn.querier(), seed, depth)
			require.NoError(t, err)
			got, err := adj.count(t.Context(), seed, depth)
			if errors.Is(err, errPrunedReach) {
				continue // a walk through a node that lost an edge at load is ClickHouse's to answer
			}
			require.NoError(t, err)
			require.Equal(t, want, got, "seed=%s depth=%d", seed, depth)
			compared++
		}
	}
	require.Positive(t, compared, "the parity check compared some walks")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := adj.count(ctx, "lb-a", 2)
	require.ErrorIs(t, err, context.Canceled)
}

func TestBlastCountAdjacencyMatchesNativeCap(t *testing.T) {
	assets := []asset.Asset{{ID: "hub", Type: "load_balancer"}}
	var edges []asset.Edge
	for i := 0; i < blastRadiusCountCap+10; i++ {
		id := fmt.Sprintf("leaf-%d", i)
		assets = append(assets, asset.Asset{ID: id, Type: "load_balancer"})
		edges = append(edges, asset.Edge{SrcID: "hub", DstID: id, EdgeType: "connected_via_sg"})
	}
	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, assets, edges, nil))
	want, err := blastRadiusCount(conn.querier(), "hub", 2)
	require.NoError(t, err)
	got, err := buildBlastAdjacency(assets, edges, asset.TargetGates(assets)).count(t.Context(), "hub", 2)
	require.NoError(t, err)
	require.Equal(t, blastRadiusCountCap, want)
	require.Equal(t, want, got)
}

func TestBlastRadiusMissingSeedIsNotMeasuredZero(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	groupAssets := []asset.Asset{{ID: "a1", Type: "load_balancer", RiskScore: 7}, {ID: "isolated-group", Type: "sso_group", RiskScore: 1}}
	exposure := []asset.Edge{{SrcID: "a1", SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet", EdgeType: "exposed_to_internet"}}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{groupAssets}, stubEdges{exposure}, stubSignals{}))
	// A zero is never the engine's to report: ClickHouse confirms it, since the
	// engine may have lost the seed's neighbours at load.
	_, err = s.BlastRadiusCount(t.Context(), "isolated-group", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing)
	// Before a topology index is published the native reader also needs
	// positive membership evidence before returning a measured count.
	_, err = s.BlastRadiusCount(t.Context(), "outside-projection", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing)
	_, err = s.BlastRadiusCount(t.Context(), "a1", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing, "a1 reaches nothing it can leave by")
	assets := []asset.Asset{{ID: "isolated", Type: "ec2_instance", RiskScore: 10}, {ID: "outside-projection", Type: "ec2_instance"}}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{append(assets, groupAssets[0])}, stubEdges{exposure}, nil))
	_, err = s.BlastRadiusCount(t.Context(), "isolated", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing)
	_, err = s.BlastRadiusCount(t.Context(), "outside-projection", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing)
}
