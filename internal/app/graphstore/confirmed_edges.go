package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// markConfirmed stamps graphschema.PropConfirmed on every edge whose type
// declares ConfirmedBy, before any consumer derives reach, risk, digests or
// snapshots: "false" for an edge its source's latest sweep did not re-read
// (graphschema.UnconfirmedEdge), "true" otherwise. The edge stays loaded, so
// Cypher, the supply-chain queries and ClickHouse readers all still see it;
// each consumer treats an unconfirmed one as neither running nor stopped: the
// blast walk does not count through it and calls both ends a lower bound
// (buildBlastAdjacency), internet reach through it is unknown
// (newReachOverlay), and the supply-chain queries return its rows marked
// running unknown.
func markConfirmed(assets []asset.Asset, edges []asset.Edge) {
	meta := make(map[string]map[string]string)
	for i := range assets {
		if graphschema.UnconfirmedSource(assets[i].Metadata) {
			meta[assets[i].ID] = assets[i].Metadata
		}
	}
	for i := range edges {
		e := &edges[i]
		if !graphschema.DeclaresConfirmedBy(e.EdgeType) {
			continue
		}
		if e.Properties == nil {
			e.Properties = map[string]string{}
		}
		e.Properties[graphschema.PropConfirmed] = "true"
		if m, ok := meta[e.SrcID]; ok && graphschema.UnconfirmedEdge(e.EdgeType, m, e.DstID) {
			e.Properties[graphschema.PropConfirmed] = "false"
		}
	}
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
