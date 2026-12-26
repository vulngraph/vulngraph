package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// BlastAdjacencyReader is the retained-adjacency surface a blast walk reads.
// *Service satisfies it.
type BlastAdjacencyReader interface {
	// BlastSeed resolves seedID to its asset representation, or ok=false when
	// seedID is not a loaded node (pruned, unknown, or no build has completed
	// yet).
	BlastSeed(seedID string) (asset.Asset, bool)
	// TryBlastExpand returns the outbound edges and reached-node assets for
	// the given frontier, or ok=false when the retained adjacency has not been
	// built yet.
	TryBlastExpand(ids []string) (edges []asset.Edge, nodes []asset.Asset, lowerBound, ok bool)
}

// BlastWalkOutcome says how a retained-adjacency walk ended. Only Complete and
// Truncated carry a radius; every other outcome is handed to the ClickHouse
// walk by the caller.
type BlastWalkOutcome string

const (
	// BlastWalkSeedMissing: the seed is not a loaded node.
	BlastWalkSeedMissing BlastWalkOutcome = "seed_missing"
	// BlastWalkUnwalkable: the seed's type is one no walk can leave.
	BlastWalkUnwalkable BlastWalkOutcome = "unwalkable"
	// BlastWalkUnavailable: a hop found no retained adjacency.
	BlastWalkUnavailable BlastWalkOutcome = "unavailable"
	// BlastWalkLowerBound: a hop lost a neighbour to pruning.
	BlastWalkLowerBound BlastWalkOutcome = "lower_bound"
	// BlastWalkSeedOnly: the seed reached no walkable neighbour, which only
	// ClickHouse can confirm.
	BlastWalkSeedOnly BlastWalkOutcome = "seed_only"
	// BlastWalkTruncated: the walk stopped at its node budget.
	BlastWalkTruncated BlastWalkOutcome = "truncated"
	// BlastWalkComplete: the walk reached its depth.
	BlastWalkComplete BlastWalkOutcome = "complete"
)

// BlastWalk is one retained-adjacency walk from a seed. Depth is the depth
// the walk resolved (the seed type's own when asked for 0 or less); StopDepth
// is the hop an Unavailable or LowerBound walk stopped at. Radius is set for
// Complete and Truncated only.
type BlastWalk struct {
	Outcome   BlastWalkOutcome
	Depth     int
	StopDepth int
	Radius    asset.BlastRadius
}

// WalkBlast walks the retained adjacency from seedID, maxDepth hops out, and
// stops once it holds maxNodes assets. It reads only g, so the walk is the
// same whether it runs beside the graph or behind the internal RPC.
func WalkBlast(g BlastAdjacencyReader, seedID string, maxDepth, maxNodes int) BlastWalk {
	seed, ok := g.BlastSeed(seedID)
	if !ok {
		return BlastWalk{Outcome: BlastWalkSeedMissing, Depth: maxDepth}
	}
	if asset.BlastUnwalkable(seed.Type, seedID) != nil {
		return BlastWalk{Outcome: BlastWalkUnwalkable, Depth: maxDepth}
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}

	seen := map[string]bool{seedID: true}
	frontier := []string{seedID}
	allAssets := []asset.Asset{seed}
	var allEdges []asset.Edge
	var sentinels []asset.Asset

	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		kEdges, kNodes, lowerBound, ok := g.TryBlastExpand(frontier)
		if !ok {
			return BlastWalk{Outcome: BlastWalkUnavailable, Depth: maxDepth, StopDepth: depth}
		}
		if lowerBound {
			return BlastWalk{Outcome: BlastWalkLowerBound, Depth: maxDepth, StopDepth: depth}
		}
		var nextFrontier []string
		for _, n := range kNodes {
			if seen[n.ID] {
				continue
			}
			seen[n.ID] = true
			nextFrontier = append(nextFrontier, n.ID)
			if graphschema.IsSentinelNodeType(n.Type) {
				sentinels = append(sentinels, n)
				continue
			}
			allAssets = append(allAssets, n)
			if len(allAssets) >= maxNodes {
				return BlastWalk{Outcome: BlastWalkTruncated, Depth: maxDepth, Radius: asset.BlastRadius{
					SeedID: seedID, Assets: allAssets, Edges: allEdges, Sentinels: sentinels,
					MaxDepth: maxDepth, Truncated: true,
				}}
			}
		}
		allEdges = append(allEdges, kEdges...)
		frontier = nextFrontier
	}
	if len(allAssets) == 1 {
		return BlastWalk{Outcome: BlastWalkSeedOnly, Depth: maxDepth}
	}
	return BlastWalk{Outcome: BlastWalkComplete, Depth: maxDepth, Radius: asset.BlastRadius{
		SeedID: seedID, Assets: allAssets, Edges: allEdges, Sentinels: sentinels, MaxDepth: maxDepth,
	}}
}
