// Package graphmem is the native in-memory property graph: typed node columns
// per label, CSR adjacency per rel table in both directions, and rel property
// columns, all declared by internal/graphschema and nothing else.
//
// A Builder turns load rows into an immutable Snapshot. A Store publishes
// snapshots behind an atomic pointer; in-place refreshes copy only the columns
// they touch and publish a new generation, so a reader holding an older
// Snapshot keeps a consistent view.
//
// Like Ladybug before it, the store is a disposable projection of ClickHouse:
// it holds nothing a rebuild cannot reproduce.
package graphmem

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// LabelID indexes a node label in graphschema.NodeLabels order.
type LabelID uint8

// RelID indexes a rel table in graphschema.Rels order.
type RelID uint8

// idProp is the primary-key column every node label declares first.
const idProp = "id"

type labelSchema struct {
	name   string
	props  []graphschema.Prop
	propIx map[string]int
}

type relSchema struct {
	name     string
	from, to LabelID
	loaded   bool
	props    []graphschema.Prop
	propIx   map[string]int
}

type schema struct {
	labels  []labelSchema
	labelIx map[string]LabelID
	rels    []relSchema
	relIx   map[string]RelID
}

// registry is the schema compiled once from graphschema. compileSchema fails
// only on a malformed registry, which is a code defect, so it panics at init
// the way regexp.MustCompile does.
var registry = mustCompileSchema()

func mustCompileSchema() *schema {
	s, err := compileSchema(graphschema.NodeLabels, graphschema.Rels)
	if err != nil {
		panic(err)
	}
	return s
}

func compileSchema(labels []graphschema.NodeLabel, rels []graphschema.Rel) (*schema, error) {
	if len(labels) > 255 || len(rels) > 255 {
		return nil, fmt.Errorf("graphmem: registry too large: %d labels, %d rels", len(labels), len(rels))
	}
	s := &schema{labelIx: map[string]LabelID{}, relIx: map[string]RelID{}}
	for i, l := range labels {
		if _, dup := s.labelIx[l.Name]; dup {
			return nil, fmt.Errorf("graphmem: duplicate node label %q", l.Name)
		}
		if len(l.Props) == 0 || l.Props[0].Name != idProp || l.Props[0].Type != graphschema.PropString {
			return nil, fmt.Errorf("graphmem: node label %q must declare a string %q first", l.Name, idProp)
		}
		ix, err := propIndex(l.Name, l.Props)
		if err != nil {
			return nil, err
		}
		s.labelIx[l.Name] = LabelID(i) //nolint:gosec // bounded by the check above
		s.labels = append(s.labels, labelSchema{name: l.Name, props: l.Props, propIx: ix})
	}
	for i, r := range rels {
		if _, dup := s.relIx[r.Name]; dup {
			return nil, fmt.Errorf("graphmem: duplicate rel %q", r.Name)
		}
		from, ok := s.labelIx[r.From]
		if !ok {
			return nil, fmt.Errorf("graphmem: rel %q: unknown FROM label %q", r.Name, r.From)
		}
		to, ok := s.labelIx[r.To]
		if !ok {
			return nil, fmt.Errorf("graphmem: rel %q: unknown TO label %q", r.Name, r.To)
		}
		ix, err := propIndex(r.Name, r.Props)
		if err != nil {
			return nil, err
		}
		s.relIx[r.Name] = RelID(i) //nolint:gosec // bounded by the check above
		s.rels = append(s.rels, relSchema{name: r.Name, from: from, to: to, loaded: r.Loaded, props: r.Props, propIx: ix})
	}
	return s, nil
}

func propIndex(table string, props []graphschema.Prop) (map[string]int, error) {
	ix := make(map[string]int, len(props))
	for i, p := range props {
		if _, dup := ix[p.Name]; dup {
			return nil, fmt.Errorf("graphmem: %s: duplicate property %q", table, p.Name)
		}
		if p.Type.DDLType() == "" {
			return nil, fmt.Errorf("graphmem: %s.%s: unknown property type %q", table, p.Name, p.Type)
		}
		ix[p.Name] = i
	}
	return ix, nil
}

// LabelByName resolves a node label name.
func LabelByName(name string) (LabelID, bool) {
	id, ok := registry.labelIx[name]
	return id, ok
}

// RelByName resolves a rel table name.
func RelByName(name string) (RelID, bool) {
	id, ok := registry.relIx[name]
	return id, ok
}

// LabelCount is the number of node labels.
func LabelCount() int { return len(registry.labels) }

// RelCount is the number of rel tables, loaded or not.
func RelCount() int { return len(registry.rels) }

// Name is the label's registry name.
func (l LabelID) Name() string { return registry.labels[l].name }

// Props are the label's property columns in DDL order; index 0 is id.
func (l LabelID) Props() []graphschema.Prop { return registry.labels[l].props }

// Prop resolves a property name to its column index on the label.
func (l LabelID) Prop(name string) (int, bool) {
	i, ok := registry.labels[l].propIx[name]
	return i, ok
}

// Name is the rel table's registry name.
func (r RelID) Name() string { return registry.rels[r].name }

// Endpoints are the rel's typed FROM and TO labels.
func (r RelID) Endpoints() (from, to LabelID) { return registry.rels[r].from, registry.rels[r].to }

// Loaded reports whether the loader fills this rel table. An unloaded rel
// exists in every snapshot with zero rows, as its Ladybug table did.
func (r RelID) Loaded() bool { return registry.rels[r].loaded }

// Props are the rel's property columns in DDL order.
func (r RelID) Props() []graphschema.Prop { return registry.rels[r].props }

// Prop resolves a property name to its column index on the rel.
func (r RelID) Prop(name string) (int, bool) {
	i, ok := registry.rels[r].propIx[name]
	return i, ok
}
