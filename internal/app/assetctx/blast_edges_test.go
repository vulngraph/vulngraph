package assetctx

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The edges served are those on a path from the seed to a listed asset, hops
// through unlisted assets included, so a smaller max_blast_radius shrinks
// them: a wide security group's walk held 1,404 edges for 1 listed asset.
func TestPathEdges(t *testing.T) {
	edges := []asset.Edge{
		{SrcID: "i-1", DstID: "sg", EdgeType: "connected_via_sg"},
		{SrcID: "i-1", DstID: "role", EdgeType: "executes_as"},
		{SrcID: "role", DstID: "secret", EdgeType: "accesses_secret"},
		{SrcID: "i-2", DstID: "sg", EdgeType: "connected_via_sg"}, // walked both ways
	}
	for i := range 100 {
		edges = append(edges, asset.Edge{SrcID: "role", DstID: fmt.Sprintf("k-%d", i), EdgeType: "accesses_secret"})
	}

	got := pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "secret"}})
	require.Equal(t, edges[:3], got, "the hops through i-1 and the role are kept")

	got = pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "secret"}, {ID: "i-2"}})
	require.Equal(t, edges[:4], got, "one shortest path each")

	require.Empty(t, pathEdges(edges, []string{"sg"}, nil))
	require.Empty(t, pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "elsewhere"}}), "an asset no edge reaches has no path")

	// Several seeds (a workload's pods) each root a path.
	got = pathEdges([]asset.Edge{{SrcID: "pod-1", DstID: "a", EdgeType: "executes_as"}, {SrcID: "pod-2", DstID: "b", EdgeType: "executes_as"}},
		[]string{"pod-1", "pod-2"}, []ReachableRow{{ID: "a"}, {ID: "b"}})
	require.Len(t, got, 2)
}

// A one-way edge is stepped only the way the attacker walk steps it: holding
// the assumed admin role gains nothing of the role that assumes it, so no
// path runs backwards along can_assume.
func TestPathEdges_OneWayEdgeIsNotWalkedBackwards(t *testing.T) {
	edges := []asset.Edge{
		{SrcID: "dev-role", DstID: "admin", EdgeType: "can_assume"},
		{SrcID: "dev-role", DstID: "secret", EdgeType: "accesses_secret"},
	}
	require.Empty(t, pathEdges(edges, []string{"admin"}, []ReachableRow{{ID: "dev-role"}, {ID: "secret"}}))
	require.Equal(t, edges, pathEdges(edges, []string{"dev-role"}, []ReachableRow{{ID: "admin"}, {ID: "secret"}}))
}
