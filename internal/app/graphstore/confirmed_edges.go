package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// confirmedEdges removes the edges their source's latest sweep did not re-read
// (graphschema.UnconfirmedEdge) before any consumer derives reach, risk,
// digests or snapshots. Such an edge is an earlier deployment's or the
// unresolved container's, and which is unknown, so loading it would count an
// image an ECS service no longer runs as running: blast reach, inherited risk
// and supply-chain chains through it. The source keeps its key in metadata,
// and a blast walk holding it reports a lower bound (unconfirmedSources), so
// the dropped edge reads as unknown, never as absent.
func confirmedEdges(assets []asset.Asset, edges []asset.Edge) []asset.Edge {
	meta := make(map[string]map[string]string)
	for i := range assets {
		if graphschema.UnconfirmedSource(assets[i].Metadata) {
			meta[assets[i].ID] = assets[i].Metadata
		}
	}
	if len(meta) == 0 {
		return edges
	}
	kept := edges[:0]
	for _, e := range edges {
		if m, ok := meta[e.SrcID]; ok && graphschema.UnconfirmedEdge(e.EdgeType, m, e.DstID) {
			continue
		}
		kept = append(kept, e)
	}
	clear(edges[len(kept):])
	return kept
}

// unconfirmedSources is the set of loaded assets whose reach over some edge
// type was not fully read (graphschema.UnconfirmedSource).
func unconfirmedSources(assets []asset.Asset) map[string]bool {
	out := make(map[string]bool)
	for i := range assets {
		if graphschema.UnconfirmedSource(assets[i].Metadata) {
			out[assets[i].ID] = true
		}
	}
	return out
}
