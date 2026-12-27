package ciem

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// EscalationEdgeType is the edge type EscalationEdges builds.
const EscalationEdgeType = "can_escalate_to"

// EscalationEdges builds one can_escalate_to edge per (source, target) pair
// of the detected CIEM paths; the sync worker writes them. These are
// IamRole→IamRole edges that power the deep CIEM Cypher queries:
//
//	MATCH (a:IamRole)-[:CanEscalateTo]->(b:IamRole) …
//
// Targets come from PrivescResult.TargetPrincipals — concrete principal ARNs
// resolved from the granting policy's resource scopes. The older single
// TargetPrincipal field only ever held the AnyPrincipal sentinel or "", both
// of which are skipped, so a writer reading it produces no edges at all.
//
// dst is looked up in the analysed asset set rather than trusted: an edge to an
// id that is not an asset is dropped at the graph engine load with no signal. A target in
// another account (swept separately) is therefore skipped and counted in
// dangling, not written blind.
func EscalationEdges(input []asset.Asset, paths []PrivescResult) (edges []asset.Edge, dangling int) {
	if len(paths) == 0 {
		return nil, 0
	}
	knownType := make(map[string]string, len(input))
	for _, a := range input {
		knownType[a.ID] = a.Type
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p.SourcePrincipal == "" {
			continue
		}
		srcType, ok := knownType[p.SourcePrincipal]
		if !ok {
			continue
		}
		for _, target := range p.TargetPrincipals {
			dstType, ok := knownType[target]
			if !ok {
				dangling++
				continue
			}
			if target == p.SourcePrincipal {
				continue // self-escalation is a node property, not an edge (BFS ignores self-loops)
			}
			key := p.SourcePrincipal + "|" + target
			if seen[key] {
				continue // dedup: one edge per (src, dst) pair
			}
			seen[key] = true
			edges = append(edges, asset.Edge{
				SrcID:    p.SourcePrincipal,
				SrcType:  srcType,
				DstID:    target,
				DstType:  dstType,
				EdgeType: EscalationEdgeType,
				Properties: map[string]string{
					"rule":  p.Rule.ID,
					"steps": joinSteps(p.Steps),
				},
			})
		}
	}
	return edges, dangling
}

// joinSteps formats a CIEM technique's attack steps as a compact string for
// the edge properties map. Used to annotate can_escalate_to edges with the
// human-readable path so Cypher queries can surface it.
func joinSteps(steps []string) string {
	if len(steps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(steps[0])
	for i := 1; i < len(steps) && i < 5; i++ { // cap at 5 to stay compact
		b.WriteString(" → ")
		b.WriteString(steps[i])
	}
	return b.String()
}
