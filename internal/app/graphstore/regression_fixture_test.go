package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

// syntheticGraph is graphparity.SyntheticGraph with its rollup as
// NodeSignals.
func syntheticGraph(seed uint64, perType, edgesPerRel int) ([]asset.Asset, []asset.Edge, map[string]NodeSignals) {
	assets, edges, sigs := graphparity.SyntheticGraph(seed, perType, edgesPerRel)
	return assets, edges, toNodeSignals(sigs)
}

func toNodeSignals(sigs map[string]graphparity.Signal) map[string]NodeSignals {
	out := make(map[string]NodeSignals, len(sigs))
	for id, s := range sigs {
		out[id] = NodeSignals{HasKEV: s.HasKEV, Exploitable: s.Exploitable, MaxScore: s.MaxScore, PrivescCount: s.PrivescCount}
	}
	return out
}
