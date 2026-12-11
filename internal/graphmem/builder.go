package graphmem

import (
	"errors"
	"fmt"
	"math"
	"slices"
)

// Errors a Builder or a refresh returns. Each is wrapped with the table, row
// or column at fault; match with errors.Is.
var (
	ErrUnknownLabel    = errors.New("graphmem: unknown node label")
	ErrUnknownRel      = errors.New("graphmem: unknown rel table")
	ErrUnknownProp     = errors.New("graphmem: unknown property")
	ErrRelNotLoaded    = errors.New("graphmem: rel table is not loaded")
	ErrBadRow          = errors.New("graphmem: malformed row")
	ErrDuplicateID     = errors.New("graphmem: duplicate primary key")
	ErrEndpointMissing = errors.New("graphmem: rel endpoint not loaded under the declared label")
	ErrBuilt           = errors.New("graphmem: builder already built")
)

// nodeTable is one label's rows. Row r's id is ids[r]; cols is aligned with
// the label's props, and cols[0] is nil because ids holds the id column.
type nodeTable struct {
	ids   []string
	index map[string]uint32
	cols  []*column
}

// relTable is one rel table. Edge e runs from src[e] (a row of the FROM
// label) to dst[e] (a row of the TO label). Edge ids are assigned in AddRel
// order, as Ladybug assigns rel offsets in COPY row order. fwdEdge holds the
// edge ids grouped by source row, fwdOff[r]..fwdOff[r+1] being row r's slice,
// ascending within a row; rev* is the same grouped by destination row.
type relTable struct {
	src, dst []uint32
	cols     []*column
	fwdOff   []uint32
	fwdEdge  []uint32
	revOff   []uint32
	revEdge  []uint32
}

// Builder accumulates load rows into a Snapshot. Add every node first (the
// sentinel MergeNode calls included), then the rels, then Build. A Builder is
// not safe for concurrent use and cannot be reused after Build.
type Builder struct {
	nodes []*nodeTable
	rels  []*relTable
	built bool
}

// NewBuilder returns an empty builder holding every registry label and rel.
func NewBuilder() *Builder {
	b := &Builder{}
	for _, l := range registry.labels {
		t := &nodeTable{index: map[string]uint32{}, cols: make([]*column, len(l.props))}
		for i := 1; i < len(l.props); i++ {
			t.cols[i] = newColumn(kindFor(l.props[i].Type))
		}
		b.nodes = append(b.nodes, t)
	}
	for _, r := range registry.rels {
		t := &relTable{cols: make([]*column, len(r.props))}
		for i, p := range r.props {
			t.cols[i] = newColumn(kindFor(p.Type))
		}
		b.rels = append(b.rels, t)
	}
	return b
}

func (b *Builder) label(name string) (LabelID, error) {
	if b.built {
		return 0, ErrBuilt
	}
	id, ok := registry.labelIx[name]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownLabel, name)
	}
	return id, nil
}

// AddNode adds one node. vals are in the label's registry property order
// (graphstore's nodeCSVCols order), id first. A NULL or empty id, a value of
// the wrong type, a wrong value count or an id already on the label is an
// error: COPY rejects all of them, and nothing is silently dropped.
func (b *Builder) AddNode(label string, vals []Value) error {
	lid, err := b.label(label)
	if err != nil {
		return err
	}
	ls := &registry.labels[lid]
	if len(vals) != len(ls.props) {
		return fmt.Errorf("%w: %s: %d values for %d columns", ErrBadRow, label, len(vals), len(ls.props))
	}
	for i, p := range ls.props {
		if err := checkKind(label, p, vals[i]); err != nil {
			return fmt.Errorf("%w: %w", ErrBadRow, err)
		}
	}
	t := b.nodes[lid]
	if _, err := t.addID(label, vals[0]); err != nil {
		return err
	}
	for i := 1; i < len(vals); i++ {
		t.cols[i].appendValue(vals[i])
	}
	return nil
}

func (t *nodeTable) addID(label string, id Value) (uint32, error) {
	if id.Kind != KindString || id.S == "" {
		return 0, fmt.Errorf("%w: %s: NULL or empty id", ErrBadRow, label)
	}
	if _, dup := t.index[id.S]; dup {
		return 0, fmt.Errorf("%w: %s id %q", ErrDuplicateID, label, id.S)
	}
	if len(t.ids) >= math.MaxUint32 {
		return 0, fmt.Errorf("%w: %s: row limit reached", ErrBadRow, label)
	}
	row := uint32(len(t.ids)) //nolint:gosec // bounded above
	t.ids = append(t.ids, id.S)
	t.index[id.S] = row
	return row, nil
}

// MergeNode is Cypher's MERGE (n:Label {id: id}) SET n.k = v, ...: when the
// id is on the label it overwrites only the named columns; otherwise it adds
// the node with the named columns set and every other column NULL. That is
// how graphstore's seedSentinels creates the internet and secret:* nodes.
func (b *Builder) MergeNode(label, id string, set map[string]Value) error {
	lid, err := b.label(label)
	if err != nil {
		return err
	}
	ls := &registry.labels[lid]
	for name, v := range set {
		i, ok := ls.propIx[name]
		if !ok {
			return fmt.Errorf("%w: %s.%s", ErrUnknownProp, label, name)
		}
		if i == 0 {
			return fmt.Errorf("%w: %s: MERGE cannot set the id", ErrBadRow, label)
		}
		if err := checkKind(label, ls.props[i], v); err != nil {
			return fmt.Errorf("%w: %w", ErrBadRow, err)
		}
	}
	t := b.nodes[lid]
	row, exists := t.index[id]
	if !exists {
		if row, err = t.addID(label, Str(id)); err != nil {
			return err
		}
		for i := 1; i < len(t.cols); i++ {
			t.cols[i].appendValue(Null())
		}
	}
	for name, v := range set {
		t.cols[ls.propIx[name]].set(int(row), v)
	}
	return nil
}

// AddRel adds one rel row from src to dst, ids resolved on the rel's typed
// FROM and TO labels. props are in the rel's registry property order
// (graphstore's ladybugRelProps order). An unloaded rel, or an endpoint not
// loaded under the declared label, is an error: graphstore's loader filters
// those rows out and counts why before they reach the engine
// (classifyRelEndpoints), so one arriving here is a loader defect.
//
// Parallel rels are kept: two rows with the same type, endpoints and
// properties are two edges, as in Ladybug. So are self-loops.
func (b *Builder) AddRel(rel, src, dst string, props []Value) error {
	if b.built {
		return ErrBuilt
	}
	rid, ok := registry.relIx[rel]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownRel, rel)
	}
	rs := &registry.rels[rid]
	if !rs.loaded {
		return fmt.Errorf("%w: %s", ErrRelNotLoaded, rel)
	}
	if len(props) != len(rs.props) {
		return fmt.Errorf("%w: %s: %d values for %d columns", ErrBadRow, rel, len(props), len(rs.props))
	}
	for i, p := range rs.props {
		if err := checkKind(rel, p, props[i]); err != nil {
			return fmt.Errorf("%w: %w", ErrBadRow, err)
		}
	}
	s, ok := b.nodes[rs.from].index[src]
	if !ok {
		return fmt.Errorf("%w: %s FROM %s id %q", ErrEndpointMissing, rel, rs.from.Name(), src)
	}
	d, ok := b.nodes[rs.to].index[dst]
	if !ok {
		return fmt.Errorf("%w: %s TO %s id %q", ErrEndpointMissing, rel, rs.to.Name(), dst)
	}
	t := b.rels[rid]
	if len(t.src) >= math.MaxUint32 {
		return fmt.Errorf("%w: %s: edge limit reached", ErrBadRow, rel)
	}
	t.src = append(t.src, s)
	t.dst = append(t.dst, d)
	for i, v := range props {
		t.cols[i].appendValue(v)
	}
	return nil
}

// Build freezes the rows into an unpublished Snapshot (generation 0) and
// builds the adjacency. The Builder cannot be used afterwards.
func (b *Builder) Build() (*Snapshot, error) {
	if b.built {
		return nil, ErrBuilt
	}
	b.built = true
	for _, t := range b.nodes {
		t.ids = slices.Clip(t.ids)
		for _, c := range t.cols {
			if c != nil {
				c.freeze()
			}
		}
	}
	for rid, t := range b.rels {
		rs := &registry.rels[rid]
		t.src, t.dst = slices.Clip(t.src), slices.Clip(t.dst)
		for _, c := range t.cols {
			c.freeze()
		}
		t.fwdOff, t.fwdEdge = groupEdges(t.src, len(b.nodes[rs.from].ids))
		t.revOff, t.revEdge = groupEdges(t.dst, len(b.nodes[rs.to].ids))
	}
	snap := &Snapshot{nodes: b.nodes, rels: b.rels}
	b.nodes, b.rels = nil, nil
	return snap, nil
}

// groupEdges is a counting sort of edge ids by endpoint row: off has rows+1
// entries and edges[off[r]:off[r+1]] are row r's edge ids, ascending.
func groupEdges(endpoint []uint32, rows int) (off, edges []uint32) {
	off = make([]uint32, rows+1)
	for _, r := range endpoint {
		off[r+1]++
	}
	for r := 1; r <= rows; r++ {
		off[r] += off[r-1]
	}
	edges = make([]uint32, len(endpoint))
	next := slices.Clone(off[:rows])
	for e, r := range endpoint {
		edges[next[r]] = uint32(e) //nolint:gosec // edge count bounded in AddRel
		next[r]++
	}
	return off, edges
}
