package graphschema

import (
	"slices"
	"strings"
)

// RunningImageIDsKey is the workload metadata key an ECS service writes when
// its running image set is incomplete: some running container resolved no
// digest, so its stored runs_image edges are not retired, and the key lists
// the images the sweep did resolve. Absent, every edge was re-read.
const RunningImageIDsKey = "running_image_ids"

// PropConfirmed is the edge property, and rel column, an edge type declaring
// ConfirmedBy carries: "false" when UnconfirmedEdge, "true" otherwise.
const PropConfirmed = "confirmed"

// EdgeUnconfirmed reports an edge whose properties mark it unconfirmed.
func EdgeUnconfirmed(props map[string]string) bool { return props[PropConfirmed] == "false" }

// ConfirmedRels are the rel tables carrying PropConfirmed, sorted.
func ConfirmedRels() []string {
	var out []string
	for _, r := range Rels {
		for _, p := range r.Props {
			if p.Name == PropConfirmed {
				out = append(out, r.Name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// BlastUnconfirmedNote is why a blast walk holding a workload whose image set
// was not all re-read, or either end of an unconfirmed edge, is not an exact
// count: the graph engine does not follow the edge, and the ClickHouse
// fallback, which does, says the same.
const BlastUnconfirmedNote = "a workload's running images were not all resolved: whether it runs an image only an earlier " +
	"deployment linked is unknown (the graph does not count it), and the unresolved container's image is unknown"

// confirmedByType maps each edge type declaring ConfirmedBy to its key.
var confirmedByType = func() map[string]string {
	m := map[string]string{}
	for _, e := range EdgeTypes {
		if e.ConfirmedBy != "" {
			m[e.Type] = e.ConfirmedBy
		}
	}
	return m
}()

// ConfirmedByKeys is every ConfirmedBy key, sorted: the source metadata a
// loader must project to apply UnconfirmedEdge.
func ConfirmedByKeys() []string {
	var out []string
	for _, key := range confirmedByType {
		if !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// DeclaresConfirmedBy reports an edge type whose edges carry PropConfirmed.
func DeclaresConfirmedBy(edgeType string) bool {
	_, ok := confirmedByType[edgeType]
	return ok
}

// UnconfirmedEdge reports an edge of edgeType to dstID that its source's
// latest sweep did not re-read: the source (metadata srcMeta) carries the
// type's ConfirmedBy key and dstID is not among the ids it lists. Such an edge
// is an earlier deployment's or the unresolved container's, and which is
// unknown, so the graph loads it marked PropConfirmed "false" and walks it as
// neither running nor stopped.
func UnconfirmedEdge(edgeType string, srcMeta map[string]string, dstID string) bool {
	key, ok := confirmedByType[edgeType]
	if !ok {
		return false
	}
	ids, incomplete := srcMeta[key]
	return incomplete && !slices.Contains(strings.Split(ids, ","), dstID)
}

// UnconfirmedSource reports a source whose metadata says some edge type's
// destination set was not fully read (a ConfirmedBy key is present): what it
// reaches over that type is a lower bound.
func UnconfirmedSource(meta map[string]string) bool {
	for _, key := range confirmedByType {
		if _, ok := meta[key]; ok {
			return true
		}
	}
	return false
}
