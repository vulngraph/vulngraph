package asset

import "github.com/vulngraph/vulngraph/internal/graphschema"

// DependentsMeasure is what an inbound dependents read of seed measured:
// Count distinct dependents, Known when Count is a measurement, LowerBound
// when it is a floor ("at least Count"). The finding context's impact and the
// enrichment a list row is served from both decide it here, so the two never
// disagree on one input.
type DependentsMeasure struct {
	Count      int
	Known      bool
	LowerBound bool
}

// MeasureDependents decides DependentsMeasure for seed (the zero asset when
// the resource is not in the inventory) from its inbound dependent edges.
// read is false when the edges could not be read. Count is unmeasured unless
// the graph models what depends on the seed's type, or models part of it and
// the read found some, and the collector read who relies on it. A read cut at
// graphschema.MaxDependentEdges, or a partly modelled type, is a floor.
func MeasureDependents(seed Asset, edges []Edge, read bool) DependentsMeasure {
	seen := map[string]bool{}
	for _, e := range edges {
		if e.SrcID != "" {
			seen[e.SrcID] = true
		}
	}
	m := DependentsMeasure{Count: len(seen)}
	floor := graphschema.DependentsFloor(seed.Type) || len(edges) > graphschema.MaxDependentEdges
	measured := graphschema.DependentsModelled(seed.Type) || floor && m.Count > 0
	m.Known = read && measured && !DependentsUnread(seed)
	m.LowerBound = m.Known && floor
	return m
}
