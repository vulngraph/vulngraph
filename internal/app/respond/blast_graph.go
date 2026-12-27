package respond

import (
	"context"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxGraphNodes and maxGraphEdges cap the graph lists embedded in the
// finding-detail response, so its size is bounded by structure: a resource
// running thousands of packages would otherwise exceed the MCP result cap.
const (
	maxGraphNodes = 100
	maxGraphEdges = 100
)

// blastNotInGraph is the unmeasured reason of a resource neither its id nor
// its name names an asset for: it is not collected or correlated yet. Its
// dependents are unknown for the same reason (assessImpact).
const blastNotInGraph = "the resource is not in the graph yet"

// RiskReader reads the finding rollup of resources. The asset API's risk
// provider implements it.
type RiskReader interface {
	RiskByResource(ctx context.Context, ids []string) (map[string]asset.AssetRisk, error)
}

// WithRisk wires the finding rollup that scores and ranks the reachable
// assets (TopReachable, the graph view). Without it they carry no score and
// BlastSummary.RiskKnown is false. Call before Decide/Context.
func (s *Service) WithRisk(r RiskReader) *Service { s.risk = r; return s }

// reachRiskFor reads the finding rollup of the walk's assets. A missing
// reader or a failed read is unknown, never a score of 0 for each.
func (s *Service) reachRiskFor(ctx context.Context, br asset.BlastRadius) reachRisk {
	if s.risk == nil {
		return reachRisk{}
	}
	if len(br.Assets) == 0 {
		return reachRisk{known: true}
	}
	ids := make([]string, len(br.Assets))
	for i, a := range br.Assets {
		ids[i] = a.ID
	}
	byID, err := s.risk.RiskByResource(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("respond: reachable assets' risk unavailable — reported unranked")
		return reachRisk{}
	}
	return reachRisk{byID: byID, known: true}
}

// reachRisk is the finding rollup of a walk's assets, the one measure their
// scores are ranked and shown by. known false means it was not read: no asset
// is then ranked, and none carries a score.
type reachRisk struct {
	byID  map[string]asset.AssetRisk
	known bool
}

func (r reachRisk) score(id string) uint8 { return r.byID[id].MaxScore }

// rank is the sort key of a reachable asset (asset.RankScore): an image whose
// risk sits unmeasured on its packages ranks above every score, never as 0.
func (r reachRisk) rank(a asset.Asset) int { return asset.RankScore(a, r.byID[a.ID]) }

// unknown reports that an asset's score is not its risk (asset.RiskUnmeasured).
func (r reachRisk) unknown(a asset.Asset) bool {
	return r.known && asset.RiskUnmeasured(a, r.byID[a.ID])
}

// setGraph fills the bounded graph lists and the whole-walk counts.
func (s *BlastSummary) setGraph(br asset.BlastRadius, risk reachRisk) {
	s.GraphAssetsTotal, s.GraphEdgesTotal = len(br.Assets), len(br.Edges)
	s.GraphEdgeCounts = map[string]int{}
	for _, e := range br.Edges {
		s.GraphEdgeCounts[e.EdgeType]++
	}
	kept := boundedGraphAssets(br.Assets, maxGraphNodes, risk)
	s.GraphAssetsTruncated = len(kept) < len(br.Assets)
	s.GraphAssets = make([]AssetRef, 0, len(kept))
	inGraph := make(map[string]bool, len(kept))
	for _, a := range kept {
		s.GraphAssets = append(s.GraphAssets, AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: risk.score(a.ID), ScoreUnknown: risk.unknown(a)})
		inGraph[a.ID] = true
	}
	s.GraphEdges, s.GraphEdgesTruncated = boundedGraphEdges(br.Edges, inGraph, maxGraphEdges, s.GraphAssetsTruncated)
}

// boundedGraphAssets keeps the seed (index 0) and the worst-finding of the
// rest, at most limit in all; in walk order when their risk was not read.
func boundedGraphAssets(assets []asset.Asset, limit int, risk reachRisk) []asset.Asset {
	if len(assets) <= limit {
		return assets
	}
	rest := append([]asset.Asset(nil), assets[1:]...)
	sort.SliceStable(rest, func(i, j int) bool { return risk.rank(rest[i]) > risk.rank(rest[j]) })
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
//
// A workload controller's walk goes through its pods (BlastRadius.Via): they
// are drawn but not counted, as on the asset page and over MCP.
func reachableAssets(br asset.BlastRadius) []asset.Asset {
	if len(br.Assets) == 0 {
		return nil
	}
	via := make(map[string]bool, len(br.Via))
	for _, id := range br.Via {
		via[id] = true
	}
	out := make([]asset.Asset, 0, len(br.Assets)-1)
	for _, a := range br.Assets[1:] {
		if !via[a.ID] {
			out = append(out, a)
		}
	}
	return out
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

func summarizeBlast(br asset.BlastRadius, known bool, risk reachRisk) BlastSummary {
	reachable := reachableAssets(br)
	s := BlastSummary{Count: len(reachable), Known: known, RiskKnown: risk.known, ByType: map[string]int{}, Truncated: br.Truncated}
	if !known {
		// The walk error's reason, carried by blastRadiusFor; a failed walk
		// has none.
		s.UnmeasuredReason = br.UnmeasuredReason
	} else {
		s.LowerBound = graphschema.BlastFloorReason(br.Truncated, br.LowerBound)
	}
	for _, a := range reachable {
		if a.Type != "" {
			s.ByType[a.Type]++
		}
	}
	s.CanAssume, s.CanAssumeRoles, s.CanAssumeTruncated = privilegeHops(br.Edges)
	s.TopReachable = topReachable(br.Assets, 5, risk)

	s.setGraph(br, risk)
	return s
}

// privilegeHops lists the walk's distinct privilege edges ("src -> dst", at
// most maxPathHops; truncated says more were left out) and counts the
// distinct roles they reach, over every edge, so "can assume N roles" counts
// roles, never edges or a capped list.
func privilegeHops(edges []asset.Edge) (hops []string, roles int, truncated bool) {
	seenHop, seenRole := map[string]bool{}, map[string]bool{}
	for _, e := range edges {
		if !isPrivilegeEdge(e.EdgeType) {
			continue
		}
		seenRole[e.DstID] = true
		hop := e.SrcID + " -> " + e.DstID
		if seenHop[hop] {
			continue
		}
		seenHop[hop] = true
		if len(hops) < maxPathHops {
			hops = append(hops, hop)
		} else {
			truncated = true
		}
	}
	return hops, len(seenRole), truncated
}

// topReachable returns the top-n assets (excluding the seed at index 0) by
// their worst open finding score, leaving out those with none. Nil when the
// rollup was not read: an unread score is not a ranking.
func topReachable(assets []asset.Asset, n int, risk reachRisk) []AssetRef {
	if len(assets) <= 1 || !risk.known {
		return nil
	}
	candidates := make([]asset.Asset, 0, len(assets)-1)
	for _, a := range assets[1:] {
		if risk.rank(a) > 0 {
			candidates = append(candidates, a)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	// Ties break by id, not walk order: the names shown are in the reuse
	// fingerprint (shownMemberNames), and the walk's order is not stable.
	sort.SliceStable(candidates, func(i, j int) bool {
		if ri, rj := risk.rank(candidates[i]), risk.rank(candidates[j]); ri != rj {
			return ri > rj
		}
		return candidates[i].ID < candidates[j].ID
	})
	if len(candidates) > n {
		candidates = candidates[:n]
	}
	refs := make([]AssetRef, len(candidates))
	for i, a := range candidates {
		refs[i] = AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: risk.score(a.ID), ScoreUnknown: risk.unknown(a)}
	}
	return refs
}

// blastIsFloor reports a walk whose count is a lower bound: it holds an
// identity whose grants are not modelled, or it stopped at its node budget
// (a truncated walk's 500 is where it stopped, not what it reaches).
func blastIsFloor(br asset.BlastRadius) bool {
	return br.LowerBound != "" || br.Truncated
}

// blastFloorReasonOf is the decision's recorded reason for a floor, "" when
// the walk was unmeasured or complete.
func blastFloorReasonOf(known bool, br asset.BlastRadius) string {
	if !known || !blastIsFloor(br) {
		return ""
	}
	return graphschema.BlastFloorReason(br.Truncated, br.LowerBound)
}
