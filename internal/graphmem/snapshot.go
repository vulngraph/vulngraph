package graphmem

import (
	"iter"
	"unsafe"
)

// NodeRef names one node: its label and its row in that label's table. Rows
// are dense, 0..NodeCount-1, in load order (the order Ladybug assigns node
// offsets in: COPY rows first, then sentinels).
type NodeRef struct {
	Label LabelID
	Row   uint32
}

// EdgeRef names one rel row: its table and its edge id. Edge ids are dense,
// 0..EdgeCount-1, in load order, and stable for the life of a snapshot and
// every refresh generation derived from it.
type EdgeRef struct {
	Rel  RelID
	Edge uint32
}

// Direction is the side of a rel an Expand walks from.
type Direction uint8

const (
	Out Direction = iota // from the FROM node to the TO node
	In                   // from the TO node back to the FROM node
)

// Snapshot is an immutable graph. Every method is safe for concurrent use.
type Snapshot struct {
	gen   uint64
	nodes []*nodeTable
	rels  []*relTable
}

// Generation is the Store generation this snapshot was published as; 0 for
// a snapshot that has not been published.
func (s *Snapshot) Generation() uint64 { return s.gen }

// NodeCount is the number of nodes with the label.
func (s *Snapshot) NodeCount(l LabelID) int { return len(s.nodes[l].ids) }

// LabelScan yields every node of the label in row order.
func (s *Snapshot) LabelScan(l LabelID) iter.Seq[NodeRef] {
	n := len(s.nodes[l].ids)
	return func(yield func(NodeRef) bool) {
		for r := range n {
			if !yield(NodeRef{Label: l, Row: uint32(r)}) { //nolint:gosec // rows fit uint32 (AddNode)
				return
			}
		}
	}
}

// Lookup finds a node by primary key on one label.
func (s *Snapshot) Lookup(l LabelID, id string) (NodeRef, bool) {
	r, ok := s.nodes[l].index[id]
	return NodeRef{Label: l, Row: r}, ok
}

// LookupAny yields every node with the id, in label order. Primary keys are
// per label, so one id can be on more than one label: graphstore's internet
// sentinel is merged onto Asset even when an asset of another label claimed
// the id first.
func (s *Snapshot) LookupAny(id string) iter.Seq[NodeRef] {
	return func(yield func(NodeRef) bool) {
		for l, t := range s.nodes {
			if r, ok := t.index[id]; ok {
				if !yield(NodeRef{Label: LabelID(l), Row: r}) { //nolint:gosec // label count bounded in compileSchema
					return
				}
			}
		}
	}
}

// NodeID is the node's primary key.
func (s *Snapshot) NodeID(n NodeRef) string { return s.nodes[n.Label].ids[n.Row] }

// NodeProp reads one property, by its index in n.Label.Props(). Index 0 is
// the id. An index outside the label's props panics, like a slice index.
func (s *Snapshot) NodeProp(n NodeRef, prop int) Value {
	t := s.nodes[n.Label]
	if prop == 0 {
		return Str(t.ids[n.Row])
	}
	return t.cols[prop].get(int(n.Row))
}

// EdgeCount is the number of rows in the rel table.
func (s *Snapshot) EdgeCount(r RelID) int { return len(s.rels[r].src) }

// RelScan yields every edge of the rel table in edge id order.
func (s *Snapshot) RelScan(r RelID) iter.Seq[EdgeRef] {
	n := len(s.rels[r].src)
	return func(yield func(EdgeRef) bool) {
		for e := range n {
			if !yield(EdgeRef{Rel: r, Edge: uint32(e)}) { //nolint:gosec // edges fit uint32 (AddRel)
				return
			}
		}
	}
}

// RelEndpoints are the edge's FROM and TO nodes.
func (s *Snapshot) RelEndpoints(e EdgeRef) (src, dst NodeRef) {
	t := s.rels[e.Rel]
	from, to := e.Rel.Endpoints()
	return NodeRef{Label: from, Row: t.src[e.Edge]}, NodeRef{Label: to, Row: t.dst[e.Edge]}
}

// RelProp reads one rel property, by its index in e.Rel.Props().
func (s *Snapshot) RelProp(e EdgeRef, prop int) Value {
	return s.rels[e.Rel].cols[prop].get(int(e.Edge))
}

// adjacency returns n's edge ids for the rel in the direction, and the
// endpoint array the neighbour is read from; nil when n's label is not the
// rel's endpoint on that side.
func (s *Snapshot) adjacency(n NodeRef, r RelID, dir Direction) (edges, nbr []uint32, nbrLabel LabelID) {
	t := s.rels[r]
	from, to := r.Endpoints()
	if dir == Out {
		if n.Label != from {
			return nil, nil, 0
		}
		return t.fwdEdge[t.fwdOff[n.Row]:t.fwdOff[n.Row+1]], t.dst, to
	}
	if n.Label != to {
		return nil, nil, 0
	}
	return t.revEdge[t.revOff[n.Row]:t.revOff[n.Row+1]], t.src, from
}

// Expand yields n's edges of the rel in the direction with the node at the
// other end, ascending by edge id. Parallel edges each appear; a self-loop
// appears once per direction. A node whose label is not the rel's endpoint
// on that side has no edges.
func (s *Snapshot) Expand(n NodeRef, r RelID, dir Direction) iter.Seq2[EdgeRef, NodeRef] {
	edges, nbr, nbrLabel := s.adjacency(n, r, dir)
	return func(yield func(EdgeRef, NodeRef) bool) {
		for _, e := range edges {
			if !yield(EdgeRef{Rel: r, Edge: e}, NodeRef{Label: nbrLabel, Row: nbr[e]}) {
				return
			}
		}
	}
}

// Degree is the number of edges Expand yields.
func (s *Snapshot) Degree(n NodeRef, r RelID, dir Direction) int {
	edges, _, _ := s.adjacency(n, r, dir)
	return len(edges)
}

// NodeCounts is the row count of every node label, empty labels included:
// the shape of graphstore's NodeTableRows.
func (s *Snapshot) NodeCounts() map[string]int64 {
	out := make(map[string]int64, len(s.nodes))
	for l, t := range s.nodes {
		out[registry.labels[l].name] = int64(len(t.ids))
	}
	return out
}

// RelCounts is the row count of every rel table, empty and unloaded tables
// included.
func (s *Snapshot) RelCounts() map[string]int64 {
	out := make(map[string]int64, len(s.rels))
	for r, t := range s.rels {
		out[registry.rels[r].name] = int64(len(t.src))
	}
	return out
}

// mapEntryBytes approximates one id-index entry (key header, row, and the
// map's slot and control overhead). The scale test checks MemoryBytes against
// the measured heap.
const mapEntryBytes = 40

// MemoryBytes approximates the snapshot's heap footprint: columns, ids,
// indexes and adjacency. Strings shared with the caller's load rows are
// counted as if owned. Columns shared with another generation are counted in
// both.
func (s *Snapshot) MemoryBytes() int64 {
	var n int64
	for _, t := range s.nodes {
		n += int64(cap(t.ids)) * int64(unsafe.Sizeof(""))
		for _, id := range t.ids {
			n += int64(len(id))
		}
		n += int64(len(t.index)) * mapEntryBytes
		for _, c := range t.cols {
			if c != nil {
				n += c.bytes()
			}
		}
	}
	for _, t := range s.rels {
		n += 4 * int64(cap(t.src)+cap(t.dst)+cap(t.fwdOff)+cap(t.fwdEdge)+cap(t.revOff)+cap(t.revEdge))
		for _, c := range t.cols {
			n += c.bytes()
		}
	}
	return n
}
