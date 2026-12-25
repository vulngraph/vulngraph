package asset

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// BlastLowerBound returns why a blast walk holding assets of these types
// counts only a floor of what its seed reaches, or "" when the walk models
// every grant it holds. A walk that holds an AWS role or user (the seed, or one
// the seed executes as or assumes) misses what that identity's policies grant
// without an edge (graphschema.BlastLowerBoundReason). The reason travels with
// the count, so no reader shows a small floor as "touches little".
func BlastLowerBound(types ...string) string {
	for _, t := range types {
		if why := graphschema.BlastLowerBoundReason(t); why != "" {
			return why
		}
	}
	return ""
}

// BlastLowerBoundOf is BlastLowerBound over a walk's assets, the seed among them.
func BlastLowerBoundOf(assets []Asset) string {
	for _, a := range assets {
		if why := graphschema.BlastLowerBoundReason(a.Type); why != "" {
			return why
		}
	}
	return ""
}

// BlastAtLeast renders a lower-bound count for a person: "at least N (why)".
func BlastAtLeast(n int, why string) string {
	return fmt.Sprintf("at least %d (%s)", n, why)
}

// ReachableCount is the blast radius as every surface states it: the assets
// the walk holds other than its seed and, for a workload, the pods its reach
// was taken through (Via): what those pods reach. Sentinels are never among
// them.
func (br BlastRadius) ReachableCount() int { return len(br.Reachable()) }

// Reachable are the assets ReachableCount counts, in walk order.
func (br BlastRadius) Reachable() []Asset {
	via := make(map[string]bool, len(br.Via))
	for _, id := range br.Via {
		via[id] = true
	}
	out := make([]Asset, 0, len(br.Assets))
	for _, a := range br.Assets {
		if a.ID != br.SeedID && !via[a.ID] {
			out = append(out, a)
		}
	}
	return out
}
