package mcp

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

type graphOut struct {
	Blast struct {
		GraphAssets []struct {
			ID    string `json:"id"`
			Score int    `json:"max_score"`
		} `json:"graph_assets"`
		GraphEdges []struct {
			Src string `json:"src_id"`
			Dst string `json:"dst_id"`
		} `json:"graph_edges"`
		AssetsTruncated bool `json:"graph_assets_truncated"`
		EdgesTruncated  bool `json:"graph_edges_truncated"`
	} `json:"blast"`
}

func boundedGraph(t *testing.T, assets []respond.AssetRef, edges []respond.EdgeRef) graphOut {
	t.Helper()
	fc := findingctx.FindingContext{ContextPack: respond.ContextPack{Blast: respond.BlastSummary{Known: true, GraphAssets: assets, GraphEdges: edges}}}
	raw, err := json.Marshal(newFindingContextResult(fc))
	require.NoError(t, err)
	var out graphOut
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func graphAssets(n int, score func(i int) uint8) []respond.AssetRef {
	out := make([]respond.AssetRef, n)
	for i := range out {
		out[i] = respond.AssetRef{ID: fmt.Sprintf("a%02d", i), Score: score(i)}
	}
	return out
}

func TestBoundBlastGraph(t *testing.T) {
	ascending := func(i int) uint8 { return uint8(i) }

	t.Run("seed first, then highest risk, even for a small walk", func(t *testing.T) {
		out := boundedGraph(t, graphAssets(5, ascending), nil)
		var ids []string
		for _, a := range out.Blast.GraphAssets {
			ids = append(ids, a.ID)
		}
		require.Equal(t, []string{"a00", "a04", "a03", "a02", "a01"}, ids)
		require.False(t, out.Blast.AssetsTruncated)
	})

	t.Run("a large walk keeps the seed and the riskiest", func(t *testing.T) {
		out := boundedGraph(t, graphAssets(60, ascending), nil)
		require.Len(t, out.Blast.GraphAssets, maxContextGraphAssets)
		require.Equal(t, "a00", out.Blast.GraphAssets[0].ID)
		require.Equal(t, 59, out.Blast.GraphAssets[1].Score)
		require.True(t, out.Blast.AssetsTruncated)
	})

	t.Run("dense edges stop at the edge bound", func(t *testing.T) {
		assets := graphAssets(10, ascending)
		var edges []respond.EdgeRef
		for _, a := range assets {
			for _, b := range assets {
				if a.ID != b.ID {
					edges = append(edges, respond.EdgeRef{SrcID: a.ID, DstID: b.ID, EdgeType: "can_reach"})
				}
			}
		}
		out := boundedGraph(t, assets, edges)
		require.Len(t, out.Blast.GraphEdges, maxContextGraphEdges)
		require.True(t, out.Blast.EdgesTruncated)
	})

	t.Run("an edge to an asset the walk never listed is not a cut", func(t *testing.T) {
		out := boundedGraph(t, graphAssets(3, ascending), []respond.EdgeRef{
			{SrcID: "a00", DstID: "a01"}, {SrcID: "a00", DstID: "elsewhere"},
		})
		require.Len(t, out.Blast.GraphEdges, 2, "passed on as the finding page has it")
		require.False(t, out.Blast.EdgesTruncated)
	})

	t.Run("an edge to an asset this bound dropped is a cut", func(t *testing.T) {
		assets := graphAssets(maxContextGraphAssets+1, func(i int) uint8 { return uint8(100 - i) })
		last := assets[len(assets)-1].ID
		out := boundedGraph(t, assets, []respond.EdgeRef{{SrcID: "a00", DstID: "a01"}, {SrcID: "a00", DstID: last}})
		require.Len(t, out.Blast.GraphEdges, 1)
		require.True(t, out.Blast.EdgesTruncated)
	})
}
