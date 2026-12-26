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

// BlastUnconfirmedNote is why a blast walk holding such a workload counts a
// lower bound: the walk follows only the edges its latest sweep re-read.
const BlastUnconfirmedNote = "a workload's running images were not all resolved: an image only an earlier deployment " +
	"linked is not counted as running, and the unresolved container's image is unknown"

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

// UnconfirmedEdge reports an edge of edgeType to dstID that its source's
// latest sweep did not re-read: the source (metadata srcMeta) carries the
// type's ConfirmedBy key and dstID is not among the ids it lists. Such an edge
// is an earlier deployment's or the unresolved container's, and which is
// unknown, so the graph neither loads it as running nor walks it.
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
