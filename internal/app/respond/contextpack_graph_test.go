package respond

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An EC2 instance running thousands of packages must not make the context
// grow with them: the lists are bounded, the counts are not.
func TestSummarizeBlast_BoundsGraphListsAndKeepsCounts(t *testing.T) {
	const n = 5000
	assets := []asset.Asset{{ID: "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc", Name: "web", Type: "ec2_instance"}}
	var edges []asset.Edge
	risk := reachRisk{byID: map[string]asset.AssetRisk{}, known: true}
	for i := range n {
		id := fmt.Sprintf("pkg:deb/ubuntu/libexample-%d@1.2.%d?arch=amd64&distro=ubuntu-22.04", i, i)
		// The stored base score runs opposite to the finding rollup: ranking
		// must follow the rollup.
		assets = append(assets, asset.Asset{ID: id, Name: id, Type: "package", RiskScore: uint8(99 - i%100)})
		risk.byID[id] = asset.AssetRisk{MaxScore: uint8(i % 100)}
		edges = append(edges, asset.Edge{SrcID: assets[0].ID, DstID: id, EdgeType: "runs_package"})
	}
	edges = append(edges, asset.Edge{SrcID: assets[0].ID, DstID: "role", EdgeType: "can_assume"})

	s := summarizeBlast(asset.BlastRadius{Assets: assets, Edges: edges}, true, risk)

	require.Equal(t, n, s.Count)
	require.Equal(t, n, s.ByType["package"])
	require.Equal(t, n+1, s.GraphAssetsTotal)
	require.Equal(t, n+1, s.GraphEdgesTotal)
	require.Equal(t, map[string]int{"runs_package": n, "can_assume": 1}, s.GraphEdgeCounts)
	require.True(t, s.GraphAssetsTruncated)
	require.True(t, s.GraphEdgesTruncated)
	require.False(t, s.Truncated, "the walk was complete; only the lists are cut")
	require.Len(t, s.GraphAssets, maxGraphNodes)
	require.LessOrEqual(t, len(s.GraphEdges), maxGraphEdges)
	require.Equal(t, assets[0].ID, s.GraphAssets[0].ID, "the seed always stays")
	for _, a := range s.GraphAssets[1:] {
		require.GreaterOrEqual(t, int(a.Score), 98, "the highest-risk assets are kept")
	}
	kept := map[string]bool{}
	for _, a := range s.GraphAssets {
		kept[a.ID] = true
	}
	for _, e := range s.GraphEdges {
		require.True(t, kept[e.SrcID] && kept[e.DstID], "no edge dangles")
	}

	out, err := json.Marshal(s)
	require.NoError(t, err)
	require.Less(t, len(out), 100*1024)
}

func TestSummarizeBlast_SmallWalkIsNotTruncated(t *testing.T) {
	assets := []asset.Asset{{ID: "a"}, {ID: "b", Type: "bucket"}}
	edges := []asset.Edge{{SrcID: "a", DstID: "b", EdgeType: "connects_to"}}
	s := summarizeBlast(asset.BlastRadius{Assets: assets, Edges: edges}, true, reachRisk{})
	require.False(t, s.GraphAssetsTruncated)
	require.False(t, s.GraphEdgesTruncated)
	require.False(t, s.Truncated)
	require.Len(t, s.GraphAssets, 2)
	require.Len(t, s.GraphEdges, 1)
	require.Equal(t, 1, s.GraphEdgeCounts["connects_to"])
}

func TestBoundedGraphEdges_PrivilegeEscalationFirst(t *testing.T) {
	in := map[string]bool{"a": true, "b": true, "c": true}
	edges := []asset.Edge{
		{SrcID: "a", DstID: "b", EdgeType: "runs_package"},
		{SrcID: "a", DstID: "c", EdgeType: "can_escalate_to"},
	}
	got, truncated := boundedGraphEdges(edges, in, 1, false)
	require.Equal(t, []EdgeRef{{SrcID: "a", DstID: "c", EdgeType: "can_escalate_to"}}, got)
	require.True(t, truncated)
}

func TestSummarizeBlast_CompleteWalkOverDisplayCapIsNotTruncated(t *testing.T) {
	assets := []asset.Asset{{ID: "seed"}}
	for i := range 150 {
		assets = append(assets, asset.Asset{ID: fmt.Sprintf("a%d", i), Type: "package"})
	}
	s := summarizeBlast(asset.BlastRadius{Assets: assets}, true, reachRisk{})
	require.False(t, s.Truncated, "Truncated means the walk hit its budget, not that the lists are cut")
	require.True(t, s.GraphAssetsTruncated)
	require.Equal(t, 150, s.Count)

	s = summarizeBlast(asset.BlastRadius{Assets: assets, Truncated: true}, true, reachRisk{})
	require.True(t, s.Truncated, "a walk that hit its budget stays truncated")
}

func TestBoundedGraphEdges_DanglingEdgeIsNotACutUnlessAssetsWere(t *testing.T) {
	in := map[string]bool{"a": true}
	edges := []asset.Edge{{SrcID: "a", DstID: "unlisted", EdgeType: "can_assume"}}
	_, truncated := boundedGraphEdges(edges, in, 10, false)
	require.False(t, truncated)
	_, truncated = boundedGraphEdges(edges, in, 10, true)
	require.True(t, truncated)
}
