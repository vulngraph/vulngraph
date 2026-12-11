// Package graphnative is the native Cypher executor: it runs the read queries
// internal/cypher parses over a graphmem.Snapshot, with the semantics the graph engine
// (the dialect) gives them, so the two engines answer every shipped query the same.
//
// Parity with the graph engine is the contract (ADR 101), down to the observable quirks:
// result values have the Go types the graph engine binding produced (INT32 columns
// as int32, counts as int64, an integer sum as *big.Int), a node returned whole
// carries every property of every table its pattern variable could bind to,
// element ids are the graph engine's table ids and offsets, unaliased columns are named
// as the dialect names them, and errors carry the graph engine's message prefixes so callers
// classify them the same way. Each measured quirk is noted where it is
// implemented.
//
// Layout: catalog.go maps the DDL tables onto graphmem; bind*.go resolves a
// parsed query into a plan; expr*.go and funcs.go evaluate expressions;
// match*.go matches patterns; project.go projects, aggregates and sorts;
// exec.go runs a plan and streams its rows; values.go converts them.
package graphnative

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphmem"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Column is one DDL column: a name and its the dialect type (STRING, INT32, DOUBLE).
type Column struct {
	Name string
	Type string
}

// TableDef is one CREATE NODE/REL TABLE statement, in DDL order. the graph engine
// assigns table ids in creation order, and a rel table takes two ids (the
// rel group and its one FROM/TO pair), so DDL order fixes every ElementID.
type TableDef struct {
	Name     string
	Rel      bool
	From, To string // rel endpoints; empty for a node table
	Columns  []Column
}

// MetaNode is the one row of a table graphmem does not hold, such as
// graphstore's _SchemaMeta: a node every unlabelled MATCH (n) still finds.
type MetaNode struct {
	Table  string
	Values map[string]string
}

// nodeTable is a node table as the executor sees it: backed by a graphmem
// label, or virtual (DDL-only) with the meta rows it was given.
type nodeTable struct {
	name    string
	tableID uint64
	cols    []Column
	colIx   map[string]int
	label   graphmem.LabelID
	backed  bool
	meta    [][]any // virtual rows, values in cols order
	// metaRows are the meta rows' offsets, 0..len(meta)-1.
	metaRows []uint32
}

// relTable is a rel table: backed by a graphmem rel, or virtual and empty
// (a DDL table nothing loads, like Edge and DeployedBy).
type relTable struct {
	name     string
	tableID  uint64
	from, to int // node table indexes
	cols     []Column
	colIx    map[string]int
	rel      graphmem.RelID
	backed   bool
}

// Catalog is the schema a query binds against.
type Catalog struct {
	nodes     []nodeTable
	rels      []relTable
	nodeByIx  map[string]int
	relByIx   map[string]int
	byLabel   []int // graphmem LabelID -> node table index
	byRel     []int // graphmem RelID -> rel table index, -1 when absent
	maxNodeID uint64
	maxRelID  uint64
}

// NewCatalog builds the catalog from the DDL tables in creation order. A
// table graphmem declares must have exactly graphmem's columns; any other
// table is virtual, holding only the meta rows given for it.
func NewCatalog(defs []TableDef, meta []MetaNode) (*Catalog, error) {
	c := &Catalog{nodeByIx: map[string]int{}, relByIx: map[string]int{}}
	c.byLabel = make([]int, graphmem.LabelCount())
	for i := range c.byLabel {
		c.byLabel[i] = -1
	}
	c.byRel = make([]int, graphmem.RelCount())
	for i := range c.byRel {
		c.byRel[i] = -1
	}
	var next uint64
	for _, d := range defs {
		if d.Rel {
			if err := c.addRel(d, next); err != nil {
				return nil, err
			}
			c.maxRelID = next
			next += 2
			continue
		}
		if err := c.addNode(d, next); err != nil {
			return nil, err
		}
		c.maxNodeID = next
		next++
	}
	for _, nl := range graphschema.NodeLabels {
		if l, ok := graphmem.LabelByName(nl.Name); !ok || c.byLabel[l] < 0 {
			return nil, fmt.Errorf("graphnative: graphmem label %s has no DDL table", nl.Name)
		}
	}
	for _, m := range meta {
		ix, ok := c.nodeByIx[m.Table]
		if !ok || c.nodes[ix].backed {
			return nil, fmt.Errorf("graphnative: meta row for %q: not a virtual node table", m.Table)
		}
		t := &c.nodes[ix]
		row := make([]any, len(t.cols))
		for i, col := range t.cols {
			if v, ok := m.Values[col.Name]; ok {
				row[i] = v
			}
		}
		var offset uint32
		if n := len(t.metaRows); n > 0 {
			offset = t.metaRows[n-1] + 1
		}
		t.meta = append(t.meta, row)
		t.metaRows = append(t.metaRows, offset)
	}
	return c, nil
}

func colIndex(cols []Column) map[string]int {
	ix := make(map[string]int, len(cols))
	for i, c := range cols {
		ix[c.Name] = i
	}
	return ix
}

func (c *Catalog) addNode(d TableDef, id uint64) error {
	if _, dup := c.nodeByIx[d.Name]; dup {
		return fmt.Errorf("graphnative: duplicate node table %q", d.Name)
	}
	t := nodeTable{name: d.Name, tableID: id, cols: d.Columns, colIx: colIndex(d.Columns)}
	if l, ok := graphmem.LabelByName(d.Name); ok {
		if err := sameColumns(d.Name, d.Columns, l.Props()); err != nil {
			return err
		}
		t.label, t.backed = l, true
		c.byLabel[l] = len(c.nodes)
	}
	c.nodeByIx[d.Name] = len(c.nodes)
	c.nodes = append(c.nodes, t)
	return nil
}

func (c *Catalog) addRel(d TableDef, id uint64) error {
	if _, dup := c.relByIx[d.Name]; dup {
		return fmt.Errorf("graphnative: duplicate rel table %q", d.Name)
	}
	from, ok := c.nodeByIx[d.From]
	if !ok {
		return fmt.Errorf("graphnative: rel %s: unknown FROM %q", d.Name, d.From)
	}
	to, ok := c.nodeByIx[d.To]
	if !ok {
		return fmt.Errorf("graphnative: rel %s: unknown TO %q", d.Name, d.To)
	}
	t := relTable{name: d.Name, tableID: id, from: from, to: to, cols: d.Columns, colIx: colIndex(d.Columns)}
	if r, ok := graphmem.RelByName(d.Name); ok {
		if err := sameColumns(d.Name, d.Columns, r.Props()); err != nil {
			return err
		}
		rf, rt := r.Endpoints()
		if c.byLabel[rf] != from || c.byLabel[rt] != to {
			return fmt.Errorf("graphnative: rel %s: DDL endpoints %s->%s differ from graphmem's", d.Name, d.From, d.To)
		}
		t.rel, t.backed = r, true
		c.byRel[r] = len(c.rels)
	}
	c.relByIx[d.Name] = len(c.rels)
	c.rels = append(c.rels, t)
	return nil
}

func sameColumns(table string, cols []Column, props []graphschema.Prop) error {
	if len(cols) != len(props) {
		return fmt.Errorf("graphnative: %s: DDL has %d columns, graphmem %d", table, len(cols), len(props))
	}
	for i, p := range props {
		if cols[i].Name != p.Name || cols[i].Type != p.Type.DDLType() {
			return fmt.Errorf("graphnative: %s column %d: DDL %s %s, graphmem %s %s",
				table, i, cols[i].Name, cols[i].Type, p.Name, p.Type.DDLType())
		}
	}
	return nil
}
