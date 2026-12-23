package respond

import (
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
	s.GraphAssets = make([]AssetRef, 0, len(kept))
	inGraph := make(map[string]bool, len(kept))
	for _, a := range kept {
		s.GraphAssets = append(s.GraphAssets, AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: a.RiskScore})
		inGraph[a.ID] = true
	}
	s.GraphEdges, s.GraphEdgesTruncated = boundedGraphEdges(br.Edges, inGraph, maxGraphEdges, s.GraphAssetsTruncated)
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

// isPrivilegeEdge reports a principal-to-principal privilege edge, from the
// graphschema registry rather than a spelled edge type.
func isPrivilegeEdge(edgeType string) bool {
	return graphschema.IsIdentityCapabilityEdge(edgeType)
}

// boundedGraphEdges keeps the edges whose two ends are both in the graph,
// privilege-escalation edges first, at most limit. Reports whether edges were
// left out by the cap, or by the asset cut; an edge to an asset the walk never
// listed is not a cut.
func boundedGraphEdges(edges []asset.Edge, inGraph map[string]bool, limit int, assetsCut bool) ([]EdgeRef, bool) {
	var priv, other []EdgeRef
	dropped := false
	for _, e := range edges {
		if !inGraph[e.SrcID] || !inGraph[e.DstID] {
			dropped = true
			continue
		}
		ref := EdgeRef{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}
		if isPrivilegeEdge(e.EdgeType) {
			priv = append(priv, ref)
		} else {
			other = append(other, ref)
		}
	}
	out := append(priv, other...)
	capped := len(out) > limit
	if capped {
		out = out[:limit]
	}
	return out, capped || (assetsCut && dropped)
}

// reachableAssets drops the seed asset — always at index 0 of a blast-radius
// walk (asset.Service.BlastRadiusDir seeds result.Assets with it before the
// BFS runs) — so every consumer of "how many/which assets are reachable"
// agrees with enrich's breakdownFromAssets and mustFixBlastThreshold: the
// resource an action targets is not itself part of its blast radius.
//
// summarizeBlast's Count and respond.Decide's blastCount both go through it;
// a bare len(br.Assets) — seed included — would disagree with enrich's must-fix
// classification by exactly one on every walk. blastCount feeds
// reasoncache.Entry.BlastRadius, the reach a person reads before approving.
func reachableAssets(assets []asset.Asset) []asset.Asset {
	if len(assets) == 0 {
		return nil
	}
	return assets[1:]
}

// lineageReachHint points an unwalkable package's reader at the reach that
// is measured: the images, hosts and repositories behind repository_lineage.
// Empty unless the blast was unwalkable and the lineage found something.
func lineageReachHint(b BlastSummary, sc *SupplyChainPath) string {
	if b.UnmeasuredReason == "" || sc == nil || (len(sc.RepoIDs) == 0 && len(sc.Workloads) == 0) {
		return ""
	}
	return fmt.Sprintf("; its reach runs through what ships it: repository_lineage lists repositories: %d, workloads and hosts: %d (running it: %d)",
		len(sc.RepoIDs), len(sc.Workloads), sc.Running)
}

func summarizeBlast(br asset.BlastRadius, known bool) BlastSummary {
	reachable := reachableAssets(br.Assets)
	s := BlastSummary{Count: len(reachable), Known: known, ByType: map[string]int{}, Truncated: br.Truncated}
	if !known {
		// Only an unwalkable seed comes back with its seed (blastRadiusFor);
		// a failed walk carries no seed and no structural reason.
		if len(br.Assets) > 0 {
			s.UnmeasuredReason = asset.BlastUnwalkableReason(asset.BlastUnwalkable(br.Assets[0].Type))
		}
	}
	for _, a := range reachable {
		if a.Type != "" {
			s.ByType[a.Type]++
		}
	}
	for _, e := range br.Edges {
		if isPrivilegeEdge(e.EdgeType) {
			if len(s.CanAssume) < maxPathHops {
				s.CanAssume = append(s.CanAssume, e.SrcID+" -> "+e.DstID)
			}
		}
	}
	// TopReachable: top-5 non-seed assets by RiskScore. Only populated when
	// the graph engine blast provider is used (RiskScore comes from the MaxScore signal
	// column written during the graph engine sync). CH-sourced walks have RiskScore=0.
	s.TopReachable = topReachable(br.Assets, 5)

	s.setGraph(br)
	return s
}

// topReachable returns the top-n assets (excluding the seed at index 0) sorted
// by RiskScore descending. Assets with RiskScore=0 are omitted to avoid noise
// on CH-sourced blast walks where the graph engine signals aren't available.
func topReachable(assets []asset.Asset, n int) []AssetRef {
	if len(assets) <= 1 {
		return nil
	}
	// Collect non-seed assets with a meaningful score.
	candidates := make([]asset.Asset, 0, len(assets)-1)
	for _, a := range assets[1:] {
		if a.RiskScore > 0 {
			candidates = append(candidates, a)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].RiskScore > candidates[j].RiskScore
	})
	if len(candidates) > n {
		candidates = candidates[:n]
	}
	refs := make([]AssetRef, len(candidates))
	for i, a := range candidates {
		refs[i] = AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: a.RiskScore}
	}
	return refs
}
