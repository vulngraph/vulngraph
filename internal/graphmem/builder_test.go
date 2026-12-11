package graphmem

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

const fixtureRows = 3

func fixtureID(l LabelID, row int) string { return fmt.Sprintf("%s:%d", l.Name(), row) }

// fixtureNodeValue is row's value for prop i. The last row is NULL in every
// non-id column, so each column type carries a NULL somewhere.
func fixtureNodeValue(l LabelID, row, i int) Value {
	if i == 0 {
		return Str(fixtureID(l, row))
	}
	if row == fixtureRows-1 {
		return Null()
	}
	return fixtureValue(l.Props()[i], fmt.Sprintf("%s.%d", l.Name(), row), row*100+i)
}

func fixtureValue(p graphschema.Prop, prefix string, n int) Value {
	switch p.Type {
	case graphschema.PropString:
		return Str(prefix + "." + p.Name)
	case graphschema.PropFloat:
		return Float(float64(n) + 0.25)
	}
	return Int(int32(n)) //nolint:gosec // small test values
}

func fixtureRelValues(r RelID, edge int) []Value {
	vals := make([]Value, len(r.Props()))
	for i, p := range r.Props() {
		vals[i] = fixtureValue(p, fmt.Sprintf("%s.%d", r.Name(), edge), edge)
	}
	return vals
}

// fixtureEdges are the rows the fixture adds to every loaded rel, by
// endpoint row: a parallel pair 0→1, then 2→1, then a 0→0 self-loop on a rel
// whose two ends are the same label.
func fixtureEdges(r RelID) [][2]int {
	edges := [][2]int{{0, 1}, {0, 1}, {2, 1}}
	if from, to := r.Endpoints(); from == to {
		edges = append(edges, [2]int{0, 0})
	}
	return edges
}

// buildFixture builds fixtureRows nodes on every registry label and the
// fixtureEdges on every loaded rel.
func buildFixture(t *testing.T) *Snapshot {
	t.Helper()
	b := NewBuilder()
	for l := range LabelCount() {
		lid := LabelID(l) //nolint:gosec // small
		for row := range fixtureRows {
			vals := make([]Value, len(lid.Props()))
			for i := range vals {
				vals[i] = fixtureNodeValue(lid, row, i)
			}
			require.NoError(t, b.AddNode(lid.Name(), vals))
		}
	}
	for r := range RelCount() {
		rid := RelID(r) //nolint:gosec // small
		if !rid.Loaded() {
			continue
		}
		from, to := rid.Endpoints()
		for e, ends := range fixtureEdges(rid) {
			require.NoError(t, b.AddRel(rid.Name(), fixtureID(from, ends[0]), fixtureID(to, ends[1]), fixtureRelValues(rid, e)))
		}
	}
	snap, err := b.Build()
	require.NoError(t, err)
	return snap
}

func TestFixtureCoversRegistry(t *testing.T) {
	assert.Equal(t, len(graphschema.NodeLabels), LabelCount())
	assert.Equal(t, 12, LabelCount(), "the fixture is meant to cover all 12 labels")
	assert.Equal(t, len(graphschema.Rels), RelCount())
	loaded := 0
	for r := range RelCount() {
		if RelID(r).Loaded() { //nolint:gosec // small
			loaded++
		}
	}
	assert.Len(t, graphschema.LoadedRels(), loaded)
}

func TestFixtureNodes(t *testing.T) {
	snap := buildFixture(t)
	counts := snap.NodeCounts()
	require.Len(t, counts, LabelCount())
	for l := range LabelCount() {
		lid := LabelID(l) //nolint:gosec // small
		assert.EqualValues(t, fixtureRows, counts[lid.Name()], lid.Name())
		var scanned []uint32
		for n := range snap.LabelScan(lid) {
			scanned = append(scanned, n.Row)
		}
		assert.Equal(t, []uint32{0, 1, 2}, scanned, lid.Name())
		for row := range fixtureRows {
			n, ok := snap.Lookup(lid, fixtureID(lid, row))
			require.True(t, ok)
			assert.Equal(t, uint32(row), n.Row) //nolint:gosec // small
			assert.Equal(t, fixtureID(lid, row), snap.NodeID(n))
			for i := range lid.Props() {
				assert.Equal(t, fixtureNodeValue(lid, row, i), snap.NodeProp(n, i), "%s row %d %s", lid.Name(), row, lid.Props()[i].Name)
			}
		}
		_, ok := snap.Lookup(lid, "absent")
		assert.False(t, ok)
	}
	// An id is a key on its label only.
	asset, _ := LabelByName(graphschema.NodeAsset)
	repo, _ := LabelByName(graphschema.NodeRepo)
	_, ok := snap.Lookup(repo, fixtureID(asset, 0))
	assert.False(t, ok)
	assert.Equal(t, []NodeRef{{Label: asset, Row: 0}}, slices.Collect(snap.LookupAny(fixtureID(asset, 0))))
}

func collectExpand(snap *Snapshot, n NodeRef, r RelID, dir Direction) (edges []uint32, nbrs []NodeRef) {
	for e, m := range snap.Expand(n, r, dir) {
		edges = append(edges, e.Edge)
		nbrs = append(nbrs, m)
	}
	return edges, nbrs
}

func TestFixtureRels(t *testing.T) {
	snap := buildFixture(t)
	counts := snap.RelCounts()
	require.Len(t, counts, RelCount())
	for r := range RelCount() {
		rid := RelID(r) //nolint:gosec // small
		if !rid.Loaded() {
			assert.Zero(t, counts[rid.Name()], "unloaded rel %s exists empty", rid.Name())
			continue
		}
		from, to := rid.Endpoints()
		ends := fixtureEdges(rid)
		require.EqualValues(t, len(ends), counts[rid.Name()], rid.Name())

		for e, end := range ends {
			ref := EdgeRef{Rel: rid, Edge: uint32(e)} //nolint:gosec // small
			src, dst := snap.RelEndpoints(ref)
			assert.Equal(t, NodeRef{Label: from, Row: uint32(end[0])}, src) //nolint:gosec // small
			assert.Equal(t, NodeRef{Label: to, Row: uint32(end[1])}, dst)   //nolint:gosec // small
			for i, want := range fixtureRelValues(rid, e) {
				assert.Equal(t, want, snap.RelProp(ref, i), "%s edge %d", rid.Name(), e)
			}
		}

		n0 := NodeRef{Label: from, Row: 0}
		edges, nbrs := collectExpand(snap, n0, rid, Out)
		wantEdges := []uint32{0, 1}
		wantNbrs := []NodeRef{{Label: to, Row: 1}, {Label: to, Row: 1}}
		if from == to {
			wantEdges = append(wantEdges, 3)
			wantNbrs = append(wantNbrs, NodeRef{Label: to, Row: 0})
		}
		assert.Equal(t, wantEdges, edges, "%s out of row 0: parallel edges both appear", rid.Name())
		assert.Equal(t, wantNbrs, nbrs, rid.Name())
		assert.Equal(t, len(wantEdges), snap.Degree(n0, rid, Out))

		edges, nbrs = collectExpand(snap, NodeRef{Label: to, Row: 1}, rid, In)
		assert.Equal(t, []uint32{0, 1, 2}, edges, "%s into row 1", rid.Name())
		assert.Equal(t, []NodeRef{{Label: from, Row: 0}, {Label: from, Row: 0}, {Label: from, Row: 2}}, nbrs, rid.Name())

		if from == to {
			edges, _ = collectExpand(snap, n0, rid, In)
			assert.Equal(t, []uint32{3}, edges, "%s self-loop also reads inbound", rid.Name())
		} else {
			edges, _ = collectExpand(snap, NodeRef{Label: to, Row: 0}, rid, Out)
			assert.Empty(t, edges, "%s: a node of the wrong label has no out-edges", rid.Name())
		}
		assert.Zero(t, snap.Degree(NodeRef{Label: from, Row: 1}, rid, Out))
	}
}

func TestExpandStopsWhenAsked(t *testing.T) {
	snap := buildFixture(t)
	rid, _ := RelByName("CanAssume")
	from, _ := rid.Endpoints()
	n := 0
	for range snap.Expand(NodeRef{Label: from, Row: 0}, rid, Out) {
		n++
		break
	}
	assert.Equal(t, 1, n)
}

func TestBuilderRejects(t *testing.T) {
	asset, _ := LabelByName(graphschema.NodeAsset)
	good := func() []Value {
		v, err := CopyValues(assetLoaderRow("a-1"))
		require.NoError(t, err)
		return v
	}
	via := []Value{Str("x")}
	tests := []struct {
		name string
		run  func(b *Builder) error
		want error
	}{
		{"unknown label", func(b *Builder) error { return b.AddNode("Device", good()) }, ErrUnknownLabel},
		{"too few values", func(b *Builder) error { return b.AddNode(graphschema.NodeAsset, good()[:3]) }, ErrBadRow},
		{"wrong type", func(b *Builder) error {
			v := good()
			v[propOf(t, asset, "score")] = Str("high")
			return b.AddNode(graphschema.NodeAsset, v)
		}, ErrBadRow},
		{"NULL id", func(b *Builder) error {
			v := good()
			v[0] = Null()
			return b.AddNode(graphschema.NodeAsset, v)
		}, ErrBadRow},
		{"empty id", func(b *Builder) error {
			v := good()
			v[0] = Str("")
			return b.AddNode(graphschema.NodeAsset, v)
		}, ErrBadRow},
		{"duplicate id", func(b *Builder) error {
			require.NoError(t, b.AddNode(graphschema.NodeAsset, good()))
			return b.AddNode(graphschema.NodeAsset, good())
		}, ErrDuplicateID},
		{"merge unknown prop", func(b *Builder) error {
			return b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{"colour": Str("red")})
		}, ErrUnknownProp},
		{"merge sets id", func(b *Builder) error {
			return b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{"id": Str("x")})
		}, ErrBadRow},
		{"merge wrong type", func(b *Builder) error {
			return b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{"score": Float(1)})
		}, ErrBadRow},
		{"unknown rel", func(b *Builder) error { return b.AddRel("Teleports", "a", "b", via) }, ErrUnknownRel},
		{"unloaded rel", func(b *Builder) error { return b.AddRel("InVPC", "a", "b", via) }, ErrRelNotLoaded},
		{"missing endpoint", func(b *Builder) error {
			require.NoError(t, b.AddNode(graphschema.NodeAsset, good()))
			return b.AddRel("Accesses", "a-1", "nowhere", via)
		}, ErrEndpointMissing},
		{"endpoint under another label", func(b *Builder) error {
			require.NoError(t, b.AddNode(graphschema.NodeAsset, good()))
			return b.AddRel("CanAssume", "a-1", "a-1", via)
		}, ErrEndpointMissing},
		{"rel prop count", func(b *Builder) error {
			require.NoError(t, b.AddNode(graphschema.NodeAsset, good()))
			return b.AddRel("Accesses", "a-1", "a-1", nil)
		}, ErrBadRow},
		{"rel prop type", func(b *Builder) error {
			require.NoError(t, b.AddNode(graphschema.NodeAsset, good()))
			return b.AddRel("Accesses", "a-1", "a-1", []Value{Int(1)})
		}, ErrBadRow},
		{"add after build", func(b *Builder) error {
			_, err := b.Build()
			require.NoError(t, err)
			return b.AddNode(graphschema.NodeAsset, good())
		}, ErrBuilt},
		{"build twice", func(b *Builder) error {
			_, err := b.Build()
			require.NoError(t, err)
			_, err = b.Build()
			return err
		}, ErrBuilt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.run(NewBuilder()), tt.want)
		})
	}
}

func TestCompileSchemaRejectsMalformedRegistry(t *testing.T) {
	id := graphschema.Prop{Name: "id", Type: graphschema.PropString}
	a := graphschema.NodeLabel{Name: "A", Props: []graphschema.Prop{id}}
	tests := map[string]struct {
		labels []graphschema.NodeLabel
		rels   []graphschema.Rel
	}{
		"duplicate label":   {[]graphschema.NodeLabel{a, a}, nil},
		"no id first":       {[]graphschema.NodeLabel{{Name: "B", Props: []graphschema.Prop{{Name: "name", Type: graphschema.PropString}}}}, nil},
		"duplicate prop":    {[]graphschema.NodeLabel{{Name: "B", Props: []graphschema.Prop{id, id}}}, nil},
		"unknown prop type": {[]graphschema.NodeLabel{{Name: "B", Props: []graphschema.Prop{id, {Name: "x", Type: "bool"}}}}, nil},
		"unknown endpoint":  {[]graphschema.NodeLabel{a}, []graphschema.Rel{{Name: "R", From: "A", To: "Z"}}},
		"duplicate rel":     {[]graphschema.NodeLabel{a}, []graphschema.Rel{{Name: "R", From: "A", To: "A"}, {Name: "R", From: "A", To: "A"}}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := compileSchema(tt.labels, tt.rels)
			require.Error(t, err)
		})
	}
}
