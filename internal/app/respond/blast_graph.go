package respond

import (
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// maxGraphNodes and maxGraphEdges cap the graph lists embedded in the
// finding-detail response, so its size is bounded by structure: a resource
// running thousands of packages would otherwise exceed the MCP result cap.
const (
	maxGraphNodes = 100
	maxGraphEdges = 100
)

// setGraph fills the bounded graph lists and the whole-walk counts.
func (s *BlastSummary) setGraph(br asset.BlastRadius) {
	s.GraphAssetsTotal, s.GraphEdgesTotal = len(br.Assets), len(br.Edges)
	s.GraphEdgeCounts = map[string]int{}
	for _, e := range br.Edges {
		s.GraphEdgeCounts[e.EdgeType]++
	}
	kept := boundedGraphAssets(br.Assets, maxGraphNodes)
	s.GraphAssetsTruncated = len(kept) < len(br.Assets)
	s.Truncated = s.Truncated || s.GraphAssetsTruncated
	s.GraphAssets = make([]AssetRef, 0, len(kept))
	inGraph := make(map[string]bool, len(kept))
	for _, a := range kept {
		s.GraphAssets = append(s.GraphAssets, AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: a.RiskScore})
		inGraph[a.ID] = true
	}
	s.GraphEdges, s.GraphEdgesTruncated = boundedGraphEdges(br.Edges, inGraph, maxGraphEdges)
}

// boundedGraphAssets keeps the seed (index 0) and the highest-risk of the rest,
// at most limit in all.
func boundedGraphAssets(assets []asset.Asset, limit int) []asset.Asset {
	if len(assets) <= limit {
		return assets
	}
	rest := append([]asset.Asset(nil), assets[1:]...)
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].RiskScore > rest[j].RiskScore })
	return append([]asset.Asset{assets[0]}, rest[:limit-1]...)
}

// boundedGraphEdges keeps the edges whose two ends are both in the graph,
// privilege-escalation edges first, at most limit. Reports whether any edge of
// the walk was left out, for either reason.
func boundedGraphEdges(edges []asset.Edge, inGraph map[string]bool, limit int) ([]EdgeRef, bool) {
	var priv, other []EdgeRef
	for _, e := range edges {
		if !inGraph[e.SrcID] || !inGraph[e.DstID] {
			continue
		}
		ref := EdgeRef{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}
		if e.EdgeType == "can_assume" || e.EdgeType == "can_escalate" {
			priv = append(priv, ref)
		} else {
			other = append(other, ref)
		}
	}
	out := append(priv, other...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, len(out) < len(edges)
}
