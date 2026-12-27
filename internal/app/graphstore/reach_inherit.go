package graphstore

import (
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// reachWhyHolderPrefix leads an inherited reason: the reason is the holder's,
// so a credential does not read as if it sat behind the balancer itself.
const reachWhyHolderPrefix = "its holder: "

// inheritedUnmeasured carries "not measured" down the same containment
// closure internetHops carries hop counts down: every node an Inherit edge
// (src → dst) or an InheritReverse edge (dst → src) places inside a node whose
// reach is not measured (own says why) is not measured either, for the same
// reason (prefixed reachWhyHolderPrefix), unless some other path measured it. Without this an image, package
// or credential inside a workload served ReachUnknown read ReachNone,
// "measured unreachable", though nothing measured it.
//
// Edges the reach walk skips (graphschema.EdgeUnconfirmed) are skipped here
// too: unconfirmedReach already names their far end. Seeds are visited in
// sorted order so a node inside two unknown holders always takes the same
// reason.
func inheritedUnmeasured(edges []asset.Edge, hops map[string]int, own func(string) string) map[string]string {
	adj := map[string][]string{}
	for i := range edges {
		e := &edges[i]
		if graphschema.EdgeUnconfirmed(e.Properties) || e.SrcID == "" || e.DstID == "" {
			continue
		}
		switch {
		case inheritEdgeTypes[e.EdgeType]:
			adj[e.SrcID] = append(adj[e.SrcID], e.DstID)
		case inheritReverseEdgeTypes[e.EdgeType]:
			adj[e.DstID] = append(adj[e.DstID], e.SrcID)
		}
	}
	seeds := make([]string, 0, len(adj))
	for id := range adj {
		if _, measured := hops[id]; !measured && own(id) != "" {
			seeds = append(seeds, id)
		}
	}
	sort.Strings(seeds)
	out := map[string]string{}
	for _, seed := range seeds {
		why := reachWhyHolderPrefix + own(seed)
		frontier := []string{seed}
		for len(frontier) > 0 {
			var next []string
			for _, id := range frontier {
				for _, dst := range adj[id] {
					if _, measured := hops[dst]; measured || out[dst] != "" || own(dst) != "" {
						continue
					}
					out[dst] = why
					next = append(next, dst)
				}
			}
			frontier = next
		}
	}
	return out
}
