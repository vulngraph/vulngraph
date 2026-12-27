package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// TestBuildBlastAdjacency_ConnectedViaSGReachable is the same-as-graph-engine pinning
// test the design note calls for: BlastRadius's retained Go
// adjacency is pinned to graphschema.LoadedRels(), not ExpandRels() (which
// neighbors()/the UI drill-down use and which deliberately excludes
// ConnectedViaSG to avoid fanning out through a shared security-group hub — see
// neighborRels' doc comment in repo.go). A node reachable ONLY via
// ConnectedViaSG must still show up in the Go-side walk, matching
// blastRadiusCount's existing untyped `[]->` Cypher scope (repo_cypher.go),
// which already includes it.
func TestBuildBlastAdjacency_ConnectedViaSGReachable(t *testing.T) {
	assets := []asset.Asset{
		{ID: "i-1", Name: "instance-1", Type: "ec2_instance", Provider: "aws"},
		{ID: "sg-1", Name: "shared-sg", Type: "security_group", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
	}

	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))

	neighbors := adj.out["i-1"]
	require.Len(t, neighbors, 1, "ConnectedViaSG must be in the retained adjacency's LoadedRels() scope")
	require.Equal(t, "sg-1", neighbors[0].id)
	require.Equal(t, "connected_via_sg", neighbors[0].edgeType)

	// End-to-end through the Service methods engineBlastProvider.BlastRadius
	// actually calls: the seed resolves, and the SG-only hop is walked.
	svc := &Service{}
	svc.blastAdj.Store(adj)

	seed, ok := svc.BlastSeed("i-1")
	require.True(t, ok)
	require.Equal(t, "ec2_instance", seed.Type)

	gotEdges, gotNodes, _, ok := svc.TryBlastExpand([]string{"i-1"})
	require.True(t, ok)
	require.Len(t, gotNodes, 1)
	require.Equal(t, "sg-1", gotNodes[0].ID)
	require.Equal(t, "security_group", gotNodes[0].Type)
	require.Len(t, gotEdges, 1)
	require.Equal(t, "connected_via_sg", gotEdges[0].EdgeType)
}

// TestBuildBlastAdjacency_PrunedEndpointExcluded verifies the second admission
// condition: an edge whose destination was pruned by filterEngineAssets (absent
// from the loaded asset slice) must not appear in the adjacency, even though
// its edge type is loaded — bulkSyncCopy's COPY step would drop that edge for
// the identical reason (missing endpoint node), so a Go adjacency that kept it
// would reach further than the graph engine itself ever could.
func TestBuildBlastAdjacency_PrunedEndpointExcluded(t *testing.T) {
	assets := []asset.Asset{
		{ID: "i-1", Name: "instance-1", Type: "ec2_instance", Provider: "aws"},
		// "dns-1" deliberately absent — simulates filterEngineAssets pruning it.
	}
	edges := []asset.Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "dns-1", DstType: "dns_record", EdgeType: "connected_via_sg"},
	}

	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))

	require.Empty(t, adj.out["i-1"], "an edge to a pruned endpoint must not be walkable")
}

// TestBuildBlastAdjacency_UnloadedRelExcluded verifies the first admission
// condition: an edge_type with no graph engine rel table (relTableForEdge returns "")
// must not appear in the adjacency even when both endpoints are loaded —
// e.g. PeeredWith is bfs_only (graphschema.Rels), never traversable.
func TestBuildBlastAdjacency_UnloadedRelExcluded(t *testing.T) {
	assets := []asset.Asset{
		{ID: "vpc-1", Name: "vpc-1", Type: "vpc", Provider: "aws"},
		{ID: "vpc-2", Name: "vpc-2", Type: "vpc", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "vpc-1", SrcType: "vpc", DstID: "vpc-2", DstType: "vpc", EdgeType: "peered_with"},
	}

	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))

	require.Empty(t, adj.out["vpc-1"], "a bfs_only edge type (PeeredWith) must not be walkable in the retained adjacency")
}

// TestServiceBlastMethods_NotBuiltFallsOpen verifies BlastSeed/TryBlastExpand
// both report ok=false before the first successful topology build — the state
// engineBlastProvider.BlastRadius must treat identically to a graph-engine-not-ready
// startup window (fall back to the ClickHouse BFS).
func TestServiceBlastMethods_NotBuiltFallsOpen(t *testing.T) {
	svc := &Service{}

	_, ok := svc.BlastSeed("i-1")
	require.False(t, ok)

	_, _, _, ok = svc.TryBlastExpand([]string{"i-1"})
	require.False(t, ok)
}

// A loaded node that lost a walkable neighbour to pruning is a lower bound; one
// whose edges were all kept, or whose lost edge is not walkable from it, is not.
func TestBuildBlastAdjacency_PrunedNeighbourMarksLowerBound(t *testing.T) {
	assets := []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		{ID: "i-2", Type: "ec2_instance", Provider: "aws"},
		{ID: "sg-1", Type: "security_group", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "gone", DstType: "dns_record", EdgeType: "connected_via_sg"},
	}
	svc := &Service{}
	svc.blastAdj.Store(buildBlastAdjacency(assets, edges, asset.TargetGates(assets)))

	_, _, lower, ok := svc.TryBlastExpand([]string{"i-1"})
	require.True(t, ok)
	require.True(t, lower, "i-1 lost a neighbour to a pruned endpoint")
	require.Len(t, svc.blastAdj.Load().out["i-1"], 1, "the kept neighbour is still walkable")

	_, _, lower, ok = svc.TryBlastExpand([]string{"i-2", "sg-1"})
	require.True(t, ok)
	require.False(t, lower, "no walkable edge was dropped for these")

	_, _, _, ok = (&Service{}).TryBlastExpand([]string{"i-1"})
	require.False(t, ok, "no build yet")
}

// The walk also follows an edge backwards, so a pruned source marks the loaded
// destination of a bidirectional edge.
func TestBuildBlastAdjacency_PrunedSourceMarksLoadedDestination(t *testing.T) {
	assets := []asset.Asset{{ID: "sg-1", Type: "security_group", Provider: "aws"}}
	edges := []asset.Edge{
		{SrcID: "i-gone", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
	}
	svc := &Service{}
	svc.blastAdj.Store(buildBlastAdjacency(assets, edges, asset.TargetGates(assets)))

	_, _, lower, ok := svc.TryBlastExpand([]string{"sg-1"})
	require.True(t, ok)
	require.True(t, lower)
}

// can_assume is walked from the assuming role to the role it assumes only. A
// role is not reached from the role it can assume, so the walk from the target
// neither reaches its sibling assumers nor loses anything when one is pruned.
// Live: staging-web's blast radius 9 counted four roles that merely assume the
// same target.
func TestBuildBlastAdjacency_CanAssumeIsWalkedForwardOnly(t *testing.T) {
	assets := []asset.Asset{
		{ID: "staging-web", Type: "iam_role", Provider: "aws"},
		{ID: "gateway", Type: "iam_role", Provider: "aws"},
		{ID: "sibling-a", Type: "iam_role", Provider: "aws"},
		{ID: "sibling-b", Type: "iam_role", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "staging-web", SrcType: "iam_role", DstID: "gateway", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "sibling-a", SrcType: "iam_role", DstID: "gateway", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "sibling-b", SrcType: "iam_role", DstID: "gateway", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "role-gone", SrcType: "iam_role", DstID: "gateway", DstType: "iam_role", EdgeType: "can_assume"},
	}
	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))
	n, err := adj.count(context.Background(), "staging-web", 3)
	require.NoError(t, err)
	require.Equal(t, 1, n, "staging-web reaches the gateway it assumes, not the gateway's other assumers")
	n, err = adj.count(context.Background(), "gateway", 3)
	require.NoError(t, err)
	require.Zero(t, n)

	svc := &Service{}
	svc.blastAdj.Store(adj)
	_, _, lower, ok := svc.TryBlastExpand([]string{"gateway"})
	require.True(t, ok)
	require.False(t, lower, "a pruned assumer is not something the gateway reaches")
}

// TryBlastExpand answers neighbours and the lower-bound flag from one load of
// the adjacency, so a topology swap cannot mix generations between them.
func TestTryBlastExpand_NeighboursAndLowerBoundFromOneLoad(t *testing.T) {
	assets := []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		{ID: "sg-1", Type: "security_group", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "gone", DstType: "dns_record", EdgeType: "connected_via_sg"},
	}
	svc := &Service{}
	svc.blastAdj.Store(buildBlastAdjacency(assets, edges, asset.TargetGates(assets)))

	gotEdges, gotNodes, lower, ok := svc.TryBlastExpand([]string{"i-1"})
	require.True(t, ok)
	require.True(t, lower)
	require.Len(t, gotEdges, 1)
	require.Len(t, gotNodes, 1)

	_, _, lower, ok = svc.TryBlastExpand([]string{"sg-1"})
	require.True(t, ok)
	require.False(t, lower)

	_, _, _, ok = (&Service{}).TryBlastExpand([]string{"i-1"})
	require.False(t, ok, "no build yet")
}
