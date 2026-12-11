package graphmem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func publishedFixture(t *testing.T) *Store {
	t.Helper()
	var st Store
	gen, err := st.Publish(buildFixture(t))
	require.NoError(t, err)
	require.Equal(t, uint64(1), gen)
	return &st
}

func TestStoreBeforePublish(t *testing.T) {
	var st Store
	assert.Nil(t, st.Current())
	assert.Zero(t, st.Generation())
	_, err := st.ApplyUpdates(nil)
	require.ErrorIs(t, err, ErrNoSnapshot)
}

func TestPublishTwiceFails(t *testing.T) {
	var st Store
	snap := buildFixture(t)
	_, err := st.Publish(snap)
	require.NoError(t, err)
	_, err = st.Publish(snap)
	require.ErrorIs(t, err, ErrPublished)
	gen, err := st.Publish(buildFixture(t))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), gen, "a rebuild is a new generation")
}

// TestRefreshGenerationIsolation: a reader holding generation 1 keeps
// reading generation 1's values after a refresh publishes generation 2, and
// the refresh copies only the columns it writes.
func TestRefreshGenerationIsolation(t *testing.T) {
	st := publishedFixture(t)
	asset, _ := LabelByName(graphschema.NodeAsset)
	pkg, _ := LabelByName(graphschema.NodePackage)
	score, cve := propOf(t, asset, "score"), propOf(t, pkg, "cve_id")
	old := st.Current()
	a0, _ := old.Lookup(asset, fixtureID(asset, 0))
	p1, _ := old.Lookup(pkg, fixtureID(pkg, 1))
	oldScore, oldCVE := old.NodeProp(a0, score), old.NodeProp(p1, cve)

	res, err := st.ApplyUpdates([]UpdateBatch{
		{Label: graphschema.NodeAsset, Cols: []string{"score"}, Rows: []NodeUpdate{
			{ID: fixtureID(asset, 0), Values: []Value{Int(99)}},
			{ID: "gone", Values: []Value{Int(1)}},
		}},
		{Label: graphschema.NodePackage, Cols: []string{"cve_id", "epss_score"}, Rows: []NodeUpdate{
			{ID: fixtureID(pkg, 1), Values: []Value{Str("CVE-2099-0001"), Float(0.5)}},
		}},
	})
	require.NoError(t, err)
	assert.Equal(t, UpdateResult{Generation: 2, Updated: 2, Missing: 1}, res)
	cur := st.Current()
	assert.Equal(t, uint64(2), cur.Generation())
	assert.Equal(t, uint64(1), old.Generation())

	assert.Equal(t, Int(99), cur.NodeProp(a0, score))
	assert.Equal(t, Str("CVE-2099-0001"), cur.NodeProp(p1, cve))
	assert.Equal(t, oldScore, old.NodeProp(a0, score), "generation 1 is unaffected")
	assert.Equal(t, oldCVE, old.NodeProp(p1, cve), "generation 1 is unaffected")

	// Only the written columns are new; the rest, and all adjacency, is shared.
	for i, c := range cur.nodes[asset].cols {
		if i == score {
			assert.NotSame(t, old.nodes[asset].cols[i], c)
		} else if c != nil {
			assert.Same(t, old.nodes[asset].cols[i], c, "Asset.%s", asset.Props()[i].Name)
		}
	}
	repo, _ := LabelByName(graphschema.NodeRepo)
	assert.Same(t, old.nodes[repo], cur.nodes[repo], "an untouched label is shared")
	for r := range cur.rels {
		assert.Same(t, old.rels[r], cur.rels[r])
	}

	// A second refresh to NULL builds on generation 2, not 1.
	res, err = st.ApplyUpdates([]UpdateBatch{{Label: graphschema.NodePackage, Cols: []string{"cve_id"}, Rows: []NodeUpdate{
		{ID: fixtureID(pkg, 1), Values: []Value{Null()}},
		{ID: fixtureID(pkg, 0), Values: []Value{Str("first")}},
		{ID: fixtureID(pkg, 0), Values: []Value{Str("last")}},
	}}})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), res.Generation)
	p0, _ := cur.Lookup(pkg, fixtureID(pkg, 0))
	assert.Equal(t, Null(), st.Current().NodeProp(p1, cve))
	assert.Equal(t, Str("last"), st.Current().NodeProp(p0, cve), "rows apply in order")
	assert.Equal(t, Str("CVE-2099-0001"), cur.NodeProp(p1, cve), "generation 2 is unaffected")
	assert.Equal(t, Int(99), st.Current().NodeProp(a0, score), "carried forward from generation 2")
}

func TestRefreshNoMatchKeepsGeneration(t *testing.T) {
	st := publishedFixture(t)
	before := st.Current()
	res, err := st.ApplyUpdates([]UpdateBatch{{Label: graphschema.NodeAsset, Cols: []string{"score"}, Rows: []NodeUpdate{
		{ID: "gone", Values: []Value{Int(1)}},
	}}})
	require.NoError(t, err)
	assert.Equal(t, UpdateResult{Generation: 1, Missing: 1}, res)
	assert.Same(t, before, st.Current())
}

func TestRefreshRejectsBeforePublishing(t *testing.T) {
	ok := UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"score"}, Rows: []NodeUpdate{{ID: "Asset:0", Values: []Value{Int(5)}}}}
	tests := []struct {
		name  string
		batch UpdateBatch
		want  error
	}{
		{"unknown label", UpdateBatch{Label: "Device", Cols: []string{"score"}}, ErrUnknownLabel},
		{"unknown column", UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"colour"}}, ErrUnknownProp},
		{"id column", UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"id"}}, ErrBadRow},
		{"column twice", UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"score", "score"}}, ErrBadRow},
		{"value count", UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"score"}, Rows: []NodeUpdate{{ID: "Asset:0"}}}, ErrBadRow},
		{"value type", UpdateBatch{Label: graphschema.NodeAsset, Cols: []string{"score"}, Rows: []NodeUpdate{{ID: "Asset:0", Values: []Value{Str("9")}}}}, ErrBadRow},
	}
	asset, _ := LabelByName(graphschema.NodeAsset)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := publishedFixture(t)
			before := st.Current()
			_, err := st.ApplyUpdates([]UpdateBatch{ok, tt.batch})
			require.ErrorIs(t, err, tt.want)
			assert.Same(t, before, st.Current(), "a rejected refresh publishes nothing, not even its valid batches")
			n, _ := before.Lookup(asset, "Asset:0")
			assert.NotEqual(t, Int(5), before.NodeProp(n, propOf(t, asset, "score")))
		})
	}
}
