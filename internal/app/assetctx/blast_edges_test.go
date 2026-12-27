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
		{SrcID: "sg", DstID: "i-1", EdgeType: "connected_via_sg"},
		{SrcID: "i-1", DstID: "role", EdgeType: "executes_as"},
		{SrcID: "role", DstID: "bucket", EdgeType: "can_access"},
		{SrcID: "i-2", DstID: "sg", EdgeType: "connected_via_sg"}, // walked against its direction
		{SrcID: "i-1", DstID: "i-2", EdgeType: "peer"},            // a second route to i-2
	}
	for i := range 100 {
		edges = append(edges, asset.Edge{SrcID: "role", DstID: fmt.Sprintf("k-%d", i), EdgeType: "can_access"})
	}

	got := pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "bucket"}})
	require.Equal(t, edges[:3], got, "the hops through i-1 and the role are kept")

	got = pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "bucket"}, {ID: "i-2"}})
	require.Equal(t, edges[:4], got, "one shortest path each, the reverse edge included")

	require.Empty(t, pathEdges(edges, []string{"sg"}, nil))
	require.Empty(t, pathEdges(edges, []string{"sg"}, []ReachableRow{{ID: "elsewhere"}}), "an asset no edge reaches has no path")

	// Several seeds (a workload's pods) each root a path.
	got = pathEdges([]asset.Edge{{SrcID: "pod-1", DstID: "a"}, {SrcID: "pod-2", DstID: "b"}}, []string{"pod-1", "pod-2"}, []ReachableRow{{ID: "a"}, {ID: "b"}})
	require.Len(t, got, 2)
}
