package graphnative

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// runVisible is run with a Visibility.
func runVisible(t *testing.T, cat *Catalog, snap *graphmem.Snapshot, vis *Visibility, q string) []string {
	t.Helper()
	p, err := Compile(context.Background(), cat, q, Options{})
	require.NoError(t, err, q)
	rows, err := p.Run(context.Background(), snap, nil, RunOptions{Visible: vis})
	require.NoError(t, err, q)
	var out []string
	for rows.HasNext() {
		vals, err := rows.Next()
		require.NoError(t, err)
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = render(v)
		}
		out = append(out, strings.Join(parts, " | "))
	}
	return out
}

// A hidden node is not scanned, not found by id and not reached over an
// edge, so counts, paths and aggregates leave it out. Asset b is hidden; the
// IamRole label is shown whole.
func TestVisibilityHidesNodesFromEveryAccessPath(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	asset, _ := graphmem.LabelByName("Asset")
	role, _ := graphmem.LabelByName("IamRole")
	vis := NewVisibility()
	vis.ShowLabel(role)
	for _, id := range []string{"a", "c"} {
		n, ok := snap.Lookup(asset, id)
		require.True(t, ok)
		vis.Show(n, snap.NodeCount(asset))
	}

	for _, c := range []struct{ q, all, scoped string }{
		{"MATCH (n:Asset) RETURN count(n)", "int64(3)", "int64(2)"},
		{"MATCH (n) RETURN count(n)", "int64(6)", "int64(5)"}, // with the _Meta node
		{"MATCH (n:Asset {id: 'b'}) RETURN count(n)", "int64(1)", "int64(0)"},
		{"MATCH (n:Asset) WHERE n.id IN ['a', 'b'] RETURN count(n)", "int64(2)", "int64(1)"},
		{"MATCH (:Asset {id: 'a'})-[:ConnectedViaSG]->(m) RETURN count(m)", "int64(2)", "int64(0)"},
		{"MATCH (:Asset {id: 'a'})-[:ConnectedViaSG*1..3]->(m) RETURN count(DISTINCT m)", "int64(2)", "int64(0)"},
		{"MATCH (:Asset {id: 'c'})<-[:ConnectedViaSG]-(m) RETURN count(m)", "int64(2)", "int64(1)"}, // c's self-loop stays
		{"MATCH p = (:Asset {id: 'a'})-[* SHORTEST 1..4]->(:Asset {id: 'c'}) RETURN count(p)", "int64(1)", "int64(0)"},
		{"MATCH (:Asset {id: 'a'})-[:HasRole]->(r)-[:CanAssume]->(s) RETURN s.id", "string(r2)", "string(r2)"},
	} {
		all := runVisible(t, cat, snap, nil, c.q)
		scoped := runVisible(t, cat, snap, vis, c.q)
		assert.Equal(t, []string{c.all}, all, c.q)
		assert.Equal(t, []string{c.scoped}, scoped, c.q)
	}
}

// A Visibility that shows nothing hides every snapshot node; the engine's
// own metadata table stays.
func TestVisibilityHidingEverything(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	got := runVisible(t, cat, snap, NewVisibility(), "MATCH (n) RETURN count(n)")
	assert.Equal(t, []string{"int64(1)"}, got)
	var nilVis *Visibility
	assert.True(t, nilVis.Shows(graphmem.NodeRef{}), "a nil Visibility shows every node")
}
