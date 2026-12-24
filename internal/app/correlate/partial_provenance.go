package correlate

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// storedProvenanceChunk bounds the source ids of one stored-edge read.
const storedProvenanceChunk = 500

// withStoredProvenance merges into each edge a partial correlate is about to
// write the evidence its stored row holds from producers this run did not
// re-derive. graph_edges keys a link on (src_id, edge_type, dst_id), and a
// partial runs only the rules whose input changed, or runs a rule over part
// of its input: a github_repo change re-derives a repo's federated_access
// from trust policies (FederationTrust) but not from workflow declarations
// (CIAccess). Written as is, that row would replace the merged
// gh_workflow+trust_policy row and drop the workflow evidence until the next
// full sweep re-derived it, while another partial could drop it again.
//
// Only a stored provenance part the new edge lacks is evidence from another
// producer; a stored row whose provenance the new edge already covers is the
// same derivation, superseded. The full sweep reads nothing back and stays the
// ground truth, so a part whose evidence is gone lasts at most until it runs.
// A failed read fails the write: a row without the other producer's evidence
// is the row this guards against.
func (s *Service) withStoredProvenance(ctx context.Context, edges []asset.Edge) ([]asset.Edge, error) {
	at := map[string]int{}
	srcs := map[string][]string{} // edge type -> source ids, each once
	seenSrc := map[string]bool{}
	for i, e := range edges {
		if e.Properties["provenance"] == "" {
			continue
		}
		at[edgeKey(e)] = i
		if k := e.EdgeType + "|" + e.SrcID; !seenSrc[k] {
			seenSrc[k] = true
			srcs[e.EdgeType] = append(srcs[e.EdgeType], e.SrcID)
		}
	}
	for edgeType, ids := range srcs {
		for start := 0; start < len(ids); start += storedProvenanceChunk {
			stored, err := s.assets.EdgesOutBatch(ctx, ids[start:min(start+storedProvenanceChunk, len(ids))], edgeType)
			if err != nil {
				return nil, fmt.Errorf("withStoredProvenance: %w", err)
			}
			for _, st := range stored {
				i, ok := at[edgeKey(st)]
				if !ok || !addsProvenance(edges[i].Properties["provenance"], st.Properties["provenance"]) {
					continue
				}
				if outranks(st, edges[i]) {
					edges[i] = freshDeclaration(mergeDuplicate(st, edges[i]), edges[i])
				} else {
					edges[i] = mergeDuplicate(edges[i], st)
				}
			}
		}
	}
	return edges, nil
}

// freshDeclaration puts the declaration keys of a freshly derived edge onto
// merged, whose base is a stored row. The stored row's declaration keys came
// from an earlier run of the same producer (the workflow declaration), so the
// fresh derivation supersedes them; mergeDuplicate alone keeps a base's own
// keys and would serve a removed workflow path until the next full sweep.
func freshDeclaration(merged, fresh asset.Edge) asset.Edge {
	var set []string
	for _, k := range declarationKeys {
		if _, ok := fresh.Properties[k]; ok && merged.Properties[k] != fresh.Properties[k] {
			set = append(set, k)
		}
	}
	if len(set) == 0 {
		return merged
	}
	props := make(map[string]string, len(merged.Properties))
	for k, v := range merged.Properties {
		props[k] = v
	}
	for _, k := range set {
		props[k] = fresh.Properties[k]
	}
	merged.Properties = props
	return merged
}

func edgeKey(e asset.Edge) string { return e.SrcID + "|" + e.EdgeType + "|" + e.DstID }

// addsProvenance reports whether stored names a provenance part current lacks.
func addsProvenance(current, stored string) bool {
	have := map[string]bool{}
	for _, p := range strings.Split(current, "+") {
		have[p] = true
	}
	for _, p := range strings.Split(stored, "+") {
		if p != "" && !have[p] {
			return true
		}
	}
	return false
}
