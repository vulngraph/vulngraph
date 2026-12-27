package asset

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// BlastLowerBound returns why a blast walk holding assets of these types
// counts only a floor of what its seed reaches, or "" when the walk models
// every grant it holds. A walk that holds an AWS role or user (the seed, or one
// the seed executes as or assumes) misses what that identity's policies grant
// without an edge, and one holding a GitHub workflow what its runners reach
// (graphschema.BlastLowerBoundReason). Every distinct reason is named. The
// reason travels with the count, so no reader shows a small floor as "touches
// little".
func BlastLowerBound(types ...string) string {
	why := make([]string, len(types))
	for i, t := range types {
		why[i] = graphschema.BlastLowerBoundReason(t)
	}
	return graphschema.BlastLowerBoundJoin(why...)
}

// BlastLowerBoundOf is BlastLowerBound over a walk's assets, the seed among
// them, and graphschema.BlastUnconfirmedNote beside it when the walk holds a
// workload whose image set was not all re-read: the walk does not count the
// images only an earlier deployment linked, so its count is a floor for that
// reason too, and the identity note must not hide it.
func BlastLowerBoundOf(assets []Asset) string {
	why := make([]string, 0, len(assets)+1)
	unconfirmed := false
	for _, a := range assets {
		why = append(why, graphschema.BlastLowerBoundReason(a.Type))
		unconfirmed = unconfirmed || graphschema.UnconfirmedSource(a.Metadata)
	}
	if unconfirmed {
		why = append(why, graphschema.BlastUnconfirmedNote)
	}
	return graphschema.BlastLowerBoundJoin(why...)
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
