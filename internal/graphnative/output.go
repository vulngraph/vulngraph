package graphnative

import (
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// propSet is the property list a node or rel value renders with. the graph engine
// types a pattern variable as the union of the columns of every table it
// could bind to, and a returned node carries all of them, NULL where its
// own table has no such column (measured: MATCH (a)-[:ContainsData]->(dc)
// RETURN a gives a every column of every node table, _SchemaMeta's included).
type propSet struct {
	node   bool
	tables []int
	names  []string
	// idx[t][i] is table t's column for names[i], or -1; nil for a table
	// outside the set.
	idx [][]int
}

// propSets interns the sets a plan uses.
type propSets struct {
	list  []*propSet
	byKey map[string]int
}

func newPropSets() *propSets { return &propSets{byKey: map[string]int{}} }

func (ps *propSets) intern(cat *Catalog, node bool, tables []int) int {
	return ps.internNames(cat, node, tables, nil)
}

// internNames is intern restricted to names, in that order: a recursive
// filter's projection. nil names keeps every column.
func (ps *propSets) internNames(cat *Catalog, node bool, tables []int, names []string) int {
	var b strings.Builder
	if node {
		b.WriteString("n:")
	} else {
		b.WriteString("r:")
	}
	for _, t := range tables {
		b.WriteString(strconv.Itoa(t) + ",")
	}
	if names != nil {
		b.WriteString("|" + strings.Join(names, ","))
	}
	key := b.String()
	if id, ok := ps.byKey[key]; ok {
		return id
	}
	s := &propSet{node: node, tables: tables}
	seen := map[string]bool{}
	var cols [][]Column
	ntables := len(cat.rels)
	if node {
		ntables = len(cat.nodes)
	}
	s.idx = make([][]int, ntables)
	for _, t := range tables {
		if node {
			cols = append(cols, cat.nodes[t].cols)
		} else {
			cols = append(cols, cat.rels[t].cols)
		}
	}
	for _, cs := range cols {
		for _, c := range cs {
			if !seen[c.Name] {
				seen[c.Name] = true
				s.names = append(s.names, c.Name)
			}
		}
	}
	if names != nil {
		s.names = names
	}
	for i, t := range tables {
		ix := map[string]int{}
		for j, c := range cols[i] {
			ix[c.Name] = j
		}
		row := make([]int, len(s.names))
		for j, n := range s.names {
			row[j] = -1
			if k, ok := ix[n]; ok {
				row[j] = k
			}
		}
		s.idx[t] = row
	}
	id := len(ps.list)
	ps.list = append(ps.list, s)
	ps.byKey[key] = id
	return id
}

// memValue converts a graphmem value.
func memValue(v graphmem.Value) any {
	switch v.Kind {
	case graphmem.KindString:
		return v.S
	case graphmem.KindInt:
		return v.I
	case graphmem.KindFloat:
		return v.F
	}
	return nil
}

// nodeProp reads column col of a node.
func nodeProp(snap *graphmem.Snapshot, cat *Catalog, n nodeRef, col int) any {
	t := &cat.nodes[n.t]
	if !t.backed {
		return t.meta[n.row][col]
	}
	return memValue(snap.NodeProp(graphmem.NodeRef{Label: t.label, Row: n.row}, col))
}

// relProp reads column col of a rel.
func relProp(snap *graphmem.Snapshot, cat *Catalog, e relRef, col int) any {
	return memValue(snap.RelProp(graphmem.EdgeRef{Rel: cat.rels[e.t].rel, Edge: e.edge}, col))
}

// relEnds are a rel's FROM and TO nodes, as catalog refs.
func relEnds(snap *graphmem.Snapshot, cat *Catalog, e relRef) (src, dst nodeRef) {
	s, d := snap.RelEndpoints(graphmem.EdgeRef{Rel: cat.rels[e.t].rel, Edge: e.edge})
	return nodeRef{t: cat.byLabel[s.Label], row: s.Row}, nodeRef{t: cat.byLabel[d.Label], row: d.Row}
}

// converter turns executor values into the engine-neutral result values.
type converter struct {
	snap *graphmem.Snapshot
	cat  *Catalog
	sets *propSets
}

// NodeKey is the id property of the node id names in snap, for a relationship
// whose endpoint the result did not return. It is false for an id that names
// no stored node (a rel, a virtual table's row, an offset past the table).
func (c *Catalog) NodeKey(snap *graphmem.Snapshot, id explore.ElementID) (string, bool) {
	for i := range c.nodes {
		t := &c.nodes[i]
		if t.tableID != id.TableID {
			continue
		}
		if !t.backed || id.Offset >= uint64(snap.NodeCount(t.label)) {
			return "", false
		}
		return snap.NodeID(graphmem.NodeRef{Label: t.label, Row: uint32(id.Offset)}), true
	}
	return "", false
}

func (cv *converter) id(table, offset uint64) explore.ElementID {
	return explore.ElementID{TableID: table, Offset: offset}
}

func (cv *converter) node(n nodeRef) explore.NodeValue {
	t := &cv.cat.nodes[n.t]
	s := cv.sets.list[n.set]
	props := make(map[string]any, len(s.names))
	ix := s.idx[n.t]
	for i, name := range s.names {
		var v any
		if ix != nil && ix[i] >= 0 {
			v = cv.value(nodeProp(cv.snap, cv.cat, n, ix[i]))
		}
		props[name] = v
	}
	return explore.NodeValue{ID: cv.id(t.tableID, uint64(n.row)), Label: t.name, Properties: props}
}

func (cv *converter) rel(e relRef) explore.RelValue {
	t := &cv.cat.rels[e.t]
	s := cv.sets.list[e.set]
	props := make(map[string]any, len(s.names))
	ix := s.idx[e.t]
	for i, name := range s.names {
		var v any
		if ix != nil && ix[i] >= 0 {
			v = cv.value(relProp(cv.snap, cv.cat, e, ix[i]))
		}
		props[name] = v
	}
	src, dst := relEnds(cv.snap, cv.cat, e)
	return explore.RelValue{
		ID:            cv.id(t.tableID, uint64(e.edge)),
		SourceID:      cv.id(cv.cat.nodes[src.t].tableID, uint64(src.row)),
		DestinationID: cv.id(cv.cat.nodes[dst.t].tableID, uint64(dst.row)),
		Label:         t.name, Properties: props,
	}
}

// cutNUL ends a string at its first NUL byte, as the graph engine binding reads
// strings as C strings (measured: 'a\u0000b' comes back as "a", and so
// does a column named by it).
func cutNUL(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}

func (cv *converter) value(v any) any {
	switch x := v.(type) {
	case string:
		return cutNUL(x)
	case dateVal:
		return x.time()
	case tsVal:
		return x.time()
	case intervalVal:
		return x.duration()
	case nodeRef:
		return cv.node(x)
	case relRef:
		return cv.rel(x)
	case *pathVal:
		p := explore.PathValue{Nodes: make([]explore.NodeValue, len(x.nodes)), Relationships: make([]explore.RelValue, len(x.rels))}
		for i, n := range x.nodes {
			p.Nodes[i] = cv.node(n)
		}
		for i, r := range x.rels {
			p.Relationships[i] = cv.rel(r)
		}
		return p
	case *listVal:
		out := make([]any, len(x.items))
		for i, e := range x.items {
			out[i] = cv.value(e)
		}
		return out
	case *structVal:
		out := make(map[string]any, len(x.keys))
		for i, k := range x.keys {
			out[cutNUL(k)] = cv.value(x.vals[i])
		}
		return out
	}
	return v
}

// checkRow is the graph engine binding's GetAsMapBounded: column names and every
// value are charged before anything is converted.
func (b *Budget) checkRow(cols []string, row []any, cv *converter) error {
	if b.MaxCellBytes <= 0 || b.MaxCellBytes > 1<<30 || b.MaxDepth <= 0 || len(cols) > 256 {
		return ErrResultLimit
	}
	for _, c := range cols {
		if len(c) > b.MaxCellBytes {
			return ErrResultLimit
		}
		if err := b.spend(len(c)*6, 0); err != nil {
			return err
		}
	}
	for _, v := range row {
		if err := b.check(v, 0, cv); err != nil {
			return err
		}
	}
	return nil
}

func (b *Budget) spend(bytes, values int) error {
	if bytes > b.Bytes || values > b.Values {
		return ErrResultLimit
	}
	b.Bytes -= bytes
	b.Values -= values
	return nil
}

func (b *Budget) text(s string) error {
	if len(s) > b.MaxCellBytes {
		return ErrResultLimit
	}
	return b.spend(len(s)*6, 0)
}

func (b *Budget) collection(n int) error {
	if b.MaxCollectionItems <= 0 || n > b.MaxCollectionItems || n > b.Values {
		return ErrResultLimit
	}
	return nil
}

func (b *Budget) check(v any, depth int, cv *converter) error {
	if depth > b.MaxDepth {
		return ErrResultLimit
	}
	if err := b.spend(64, 1); err != nil {
		return err
	}
	switch x := v.(type) {
	case string:
		return b.text(x)
	case *listVal:
		if err := b.collection(len(x.items)); err != nil {
			return err
		}
		for _, e := range x.items {
			if err := b.check(e, depth+1, cv); err != nil {
				return err
			}
		}
	case *structVal:
		if err := b.collection(len(x.keys)); err != nil {
			return err
		}
		for i, k := range x.keys {
			if err := b.text(k); err != nil {
				return err
			}
			if err := b.check(x.vals[i], depth+1, cv); err != nil {
				return err
			}
		}
	case nodeRef:
		return b.entity(cv.sets.list[x.set], depth, func(col int) any { return nodeProp(cv.snap, cv.cat, x, col) }, x.t)
	case relRef:
		return b.entity(cv.sets.list[x.set], depth, func(col int) any { return relProp(cv.snap, cv.cat, x, col) }, x.t)
	case *pathVal:
		nodes := make([]any, len(x.nodes))
		for i, n := range x.nodes {
			nodes[i] = n
		}
		rels := make([]any, len(x.rels))
		for i, r := range x.rels {
			rels[i] = r
		}
		if err := b.check(flatList(nodes), depth+1, cv); err != nil {
			return err
		}
		return b.check(flatList(rels), depth+1, cv)
	}
	return nil
}

func (b *Budget) entity(s *propSet, depth int, prop func(col int) any, t int) error {
	if err := b.collection(len(s.names)); err != nil {
		return err
	}
	ix := s.idx[t]
	for i, name := range s.names {
		if err := b.text(name); err != nil {
			return err
		}
		var v any
		if ix != nil && ix[i] >= 0 {
			v = prop(ix[i])
		}
		if err := b.check(v, depth+1, cv0); err != nil {
			return err
		}
	}
	return nil
}

// cv0 is the converter for a scalar property value, which never needs one.
var cv0 *converter
