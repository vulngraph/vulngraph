package assetctx

import "github.com/vulngraph/vulngraph/internal/app/asset"

// pathEdges are the walk's edges on one shortest path from a seed to each
// listed asset, in the walk's order. The walk of a wide asset holds far more
// edges than the listed assets need, so serving them all leaves
// max_blast_radius unable to shrink the answer; a path, not just the edges
// among the listed assets, keeps the hops through unlisted assets that
// connect them. An edge is stepped only the ways the attacker walk steps it
// (asset.AttackFollows), so a path is one the walk could have taken.
func pathEdges(edges []asset.Edge, seeds []string, listed []ReachableRow) []asset.Edge {
	adj := make(map[string][]int, len(edges))
	for i, e := range edges {
		out, in := asset.AttackFollows(e.EdgeType)
		if out {
			adj[e.SrcID] = append(adj[e.SrcID], i)
		}
		if in {
			adj[e.DstID] = append(adj[e.DstID], i)
		}
	}
	// via is the edge a node was first reached by and from the node it was
	// reached from; a seed has none (-1).
	via := make(map[string]int, len(adj))
	from := make(map[string]string, len(adj))
	queue := make([]string, 0, len(adj))
	for _, s := range seeds {
		if _, ok := via[s]; !ok {
			via[s] = -1
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, i := range adj[n] {
			next := edges[i].DstID
			if next == n {
				next = edges[i].SrcID
			}
			if _, seen := via[next]; !seen {
				via[next], from[next] = i, n
				queue = append(queue, next)
			}
		}
	}
	keep := make([]bool, len(edges))
	for _, r := range listed {
		for n := r.ID; ; n = from[n] {
			i, ok := via[n]
			if !ok || i < 0 || keep[i] {
				break
			}
			keep[i] = true
		}
	}
	out := make([]asset.Edge, 0, len(listed))
	for i, e := range edges {
		if keep[i] {
			out = append(out, e)
		}
	}
	return out
}
