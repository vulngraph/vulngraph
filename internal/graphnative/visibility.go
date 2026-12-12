package graphnative

import "github.com/vulngraph/vulngraph/internal/graphmem"

// Visibility restricts a run to some of a snapshot's nodes. A hidden node is
// never scanned, found by id or reached over an edge, so to the query it does
// not exist: counts, paths and aggregates see only what is shown. A nil
// Visibility shows every node. It is built for one snapshot and is read-only
// once built, so runs on that snapshot may share it.
type Visibility struct {
	labels []labelVisibility
}

type labelVisibility struct {
	all  bool
	rows []uint64 // bitset over the label's rows; nil with all false hides the label
}

// NewVisibility returns a Visibility that hides every node; Show and ShowLabel
// reveal them.
func NewVisibility() *Visibility {
	return &Visibility{labels: make([]labelVisibility, graphmem.LabelCount())}
}

// ShowLabel shows every node of the label.
func (v *Visibility) ShowLabel(l graphmem.LabelID) {
	v.labels[l] = labelVisibility{all: true}
}

// Show shows one node. rows is the label's node count in the snapshot the
// Visibility is for.
func (v *Visibility) Show(n graphmem.NodeRef, rows int) {
	lv := &v.labels[n.Label]
	if lv.all {
		return
	}
	if lv.rows == nil {
		lv.rows = make([]uint64, (rows+63)/64)
	}
	lv.rows[n.Row/64] |= 1 << (n.Row % 64)
}

// Shows reports whether the node is visible.
func (v *Visibility) Shows(n graphmem.NodeRef) bool {
	if v == nil {
		return true
	}
	lv := &v.labels[n.Label]
	if lv.all {
		return true
	}
	w := int(n.Row / 64)
	return w < len(lv.rows) && lv.rows[w]&(1<<(n.Row%64)) != 0
}
