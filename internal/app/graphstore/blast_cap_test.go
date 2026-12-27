package graphstore

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A walk that reaches the node budget stops there and says its count is a
// floor, so the score factor and the must-fix reason read "at least 500". A
// sentinel met on the way never spends the budget, so a cut walk reads
// exactly 500, and a cut walk that holds an AWS identity names both gaps.
func TestBlastAdjacency_CappedWalkIsALowerBound(t *testing.T) {
	assets := []asset.Asset{{ID: "i-seed", Type: "ec2_instance", Provider: "aws"}}
	var edges []asset.Edge
	// The internet node is a sentinel by id, met first.
	assets = append(assets, asset.Asset{ID: InternetNodeID, Type: "ec2_instance"})
	edges = append(edges, asset.Edge{SrcID: "i-seed", SrcType: "ec2_instance", DstID: InternetNodeID, DstType: "ec2_instance", EdgeType: "connected_via_sg"})
	for i := 0; i < blastRadiusCountCap+20; i++ {
		id := fmt.Sprintf("i-%d", i)
		assets = append(assets, asset.Asset{ID: id, Type: "ec2_instance", Provider: "aws"})
		edges = append(edges, asset.Edge{SrcID: "i-seed", SrcType: "ec2_instance", DstID: id, DstType: "ec2_instance", EdgeType: "connected_via_sg"})
	}
	n, lowerBound, err := buildBlastAdjacency(assets, edges, asset.TargetGates(assets)).measure(context.Background(), "i-seed", 2)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastNodeBudget, n)
	require.Equal(t, graphschema.BlastBudgetNote, lowerBound)
	require.Equal(t, graphschema.BlastBudgetNote+"; "+graphschema.BlastIdentityAlsoNote, cappedLowerBound(graphschema.BlastLowerBoundNote),
		"a cut walk that holds an AWS identity names both gaps")
	require.Equal(t, graphschema.BlastBudgetNote+"; "+graphschema.BlastUnconfirmedNote, cappedLowerBound(graphschema.BlastUnconfirmedNote),
		"any other gap is named as it is, never as an identity's grants")
}

// The review's gap: the engine count never applied the target floor the
// ClickHouse walk does, so it read exact where the asset page read "at
// least". It now judges the walk by the same asset.TargetGates, computed over
// the whole load: a target group filterEngineAssets drops still counts as
// inventory. A fully read balancer is answered in memory, never by ClickHouse;
// a non-AWS balancer has no gate; an identity floor is named first, as the
// ClickHouse walk names it.
func TestBlastAdjacency_TargetFloorMatchesClickHouse(t *testing.T) {
	fwd := func(tg string) string {
		return `[{"port":443,"protocol":"TCP","forward":"open","target_groups":["` + tg + `"]}]`
	}
	load := []asset.Asset{
		{ID: "clb-unread", Type: "load_balancer", Provider: "aws", Metadata: map[string]string{"type": "classic"}},
		{ID: "clb-read", Type: "load_balancer", Provider: "aws", Metadata: map[string]string{"type": "classic", "instances": "i-1"}},
		{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		{ID: "nlb", Type: "load_balancer", Provider: "aws", Metadata: map[string]string{"type": "network", "listener_forwarding": fwd("tg-dropped")}},
		// Read and empty: filterEngineAssets drops it, the gate still finds it.
		{ID: "tg-dropped", Type: lbTargetGroupType, Provider: "aws", Metadata: map[string]string{"target_type": "instance", "targets": ""}},
		{ID: "nlb-gone", Type: "load_balancer", Provider: "aws", Metadata: map[string]string{"type": "network", "listener_forwarding": fwd("tg-never")}},
		{ID: "i-2", Type: "ec2_instance", Provider: "aws"},
		{ID: "role", Type: "iam_role", Provider: "aws"},
		{ID: "gcp-lb", Type: "load_balancer", Provider: "gcp"},
		{ID: "vm", Type: "gce_instance", Provider: "gcp"},
	}
	edges := []asset.Edge{
		{SrcID: "clb-unread", SrcType: "load_balancer", DstID: "i-2", DstType: "ec2_instance", EdgeType: "connected_via_sg"},
		{SrcID: "clb-read", SrcType: "load_balancer", DstID: "i-1", DstType: "ec2_instance", EdgeType: "routes_to"},
		{SrcID: "nlb", SrcType: "load_balancer", DstID: "i-2", DstType: "ec2_instance", EdgeType: "connected_via_sg"},
		{SrcID: "nlb-gone", SrcType: "load_balancer", DstID: "i-2", DstType: "ec2_instance", EdgeType: "connected_via_sg"},
		{SrcID: "i-2", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "has_role"},
		{SrcID: "gcp-lb", SrcType: "load_balancer", DstID: "vm", DstType: "gce_instance", EdgeType: "routes_to"},
	}
	gates := asset.TargetGates(load)
	var loaded []asset.Asset
	for _, a := range load {
		if a.ID != "tg-dropped" {
			loaded = append(loaded, a)
		}
	}
	adj := buildBlastAdjacency(loaded, edges, gates)
	measure := func(seed string, depth int) (int, string) {
		n, lowerBound, err := adj.measure(context.Background(), seed, depth)
		require.NoError(t, err, "%s: answered in memory, never handed to ClickHouse", seed)
		return n, lowerBound
	}

	_, lowerBound := measure("clb-unread", 1)
	require.Equal(t, graphschema.BlastUnresolvedTargetNote, lowerBound, "registrations not read")
	_, lowerBound = measure("nlb-gone", 1)
	require.Equal(t, graphschema.BlastUnresolvedTargetNote, lowerBound, "forwards to a group outside the inventory")
	n, lowerBound := measure("clb-read", 2)
	require.Equal(t, 1, n)
	require.Empty(t, lowerBound, "every registration read and inventoried: exact")
	_, lowerBound = measure("nlb", 1)
	require.Empty(t, lowerBound, "the group the filter dropped is still inventory")
	_, lowerBound = measure("nlb-gone", 2)
	require.Equal(t, graphschema.BlastLowerBoundNote, lowerBound, "an identity floor is named first, as the ClickHouse walk names it")
	n, lowerBound = measure("gcp-lb", 2)
	require.Equal(t, 1, n)
	require.Empty(t, lowerBound, "a non-AWS balancer forwards through no listener keys")

	// Through the service, after a real sync: the count the enrichment reads
	// is the engine's (no ErrBlastSeedMissing, so no ClickHouse walk), and the
	// group the filter dropped still resolves.
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{slices.Clone(load)}, stubEdges{edges}, nil))
	n, lowerBound, err = svc.BlastRadiusMeasure(t.Context(), "clb-read", 2)
	require.NoError(t, err, "a fully read balancer is never handed to ClickHouse")
	require.Equal(t, 1, n)
	require.Empty(t, lowerBound)
	_, lowerBound, err = svc.BlastRadiusMeasure(t.Context(), "clb-unread", 1)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastUnresolvedTargetNote, lowerBound)
	_, lowerBound, err = svc.BlastRadiusMeasure(t.Context(), "nlb", 1)
	require.NoError(t, err)
	require.Empty(t, lowerBound, "the sync judged the gates before the filter dropped the group")
}

// The engine count names a grant on every secret as the ClickHouse walk
// does: the sentinel is not counted, so the instance's "at least 2" says why.
func TestBlastAdjacency_WildcardSecretGrantIsNamed(t *testing.T) {
	assets := []asset.Asset{
		{ID: "vm", Type: "ec2_instance", Provider: "aws"},
		{ID: "role", Type: "iam_role", Provider: "aws"},
		{ID: "sg", Type: "security_group", Provider: "aws"},
		{ID: secretWildcardID, Type: secretWildcardType},
		{ID: "vm-plain", Type: "ec2_instance", Provider: "aws"},
		{ID: "sg-plain", Type: "security_group", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "vm", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "has_role"},
		{SrcID: "vm", SrcType: "ec2_instance", DstID: "sg", DstType: "security_group", EdgeType: "connected_via_sg"},
		{SrcID: "role", SrcType: "iam_role", DstID: secretWildcardID, DstType: secretWildcardType, EdgeType: "accesses_secret"},
		{SrcID: "vm-plain", SrcType: "ec2_instance", DstID: "sg-plain", DstType: "security_group", EdgeType: "connected_via_sg"},
	}
	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))
	n, lowerBound, err := adj.measure(context.Background(), "vm", 2)
	require.NoError(t, err)
	require.Equal(t, 2, n, "the sentinel is not counted")
	require.Equal(t, graphschema.WithSecretWildcard(graphschema.BlastLowerBoundNote), lowerBound)
	_, lowerBound, err = adj.measure(context.Background(), "vm-plain", 2)
	require.NoError(t, err)
	require.Empty(t, lowerBound)
}
