package graphnative

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

func TestSetSemanticsAfter(t *testing.T) {
	for _, c := range []struct {
		q    string
		want bool
	}{
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id", true},
		{"MATCH (a)-[*1..3]->(b) RETURN collect(DISTINCT b.id)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN a.id, min(b.id), max(b.id), count(DISTINCT b)", true},
		{"MATCH (a)-[*1..3]->(b) WITH DISTINCT b RETURN count(*)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN b.id", false},
		{"MATCH (a)-[*1..3]->(b) RETURN count(*)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN collect(b.id)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT * ", true},
		{"MATCH (a)-[*1..3]->(b) RETURN *, min(b.id)", false},
		{"MATCH (a)-[*1..3]->(b) MATCH (b)-[]->(c) RETURN DISTINCT c.id", true},
	} {
		q, err := cypher.Parse(c.q)
		require.NoError(t, err, c.q)
		assert.Equal(t, c.want, setSemanticsAfter(q.Head.Clauses, 0), c.q)
	}
}

func TestCountRefs(t *testing.T) {
	q, err := cypher.Parse("MATCH (a)-[r*1..3]->(b)-[s]->(c) WHERE EXISTS { MATCH (c)-[]->(d) } RETURN a.id, s")
	require.NoError(t, err)
	refs := countRefs(q.Head)
	assert.Equal(t, 2, refs["a"])
	assert.Equal(t, 1, refs["r"])
	assert.Equal(t, 1, refs["b"], "a junction is written once; step.leaf keeps it bound")
	assert.Equal(t, 2, refs["s"])
	assert.Equal(t, 2, refs["c"], "an EXISTS pattern reads c")
	assert.Equal(t, 1, refs["d"])
}

func TestPercentileOf(t *testing.T) {
	vals := []any{int64(4), int64(1), int64(3), int64(2)}
	for _, c := range []struct {
		p    float64
		cont bool
		want any
	}{
		{0.5, true, 2.5}, {0.25, true, 1.75}, {0, true, 1.0}, {1, true, 4.0},
		{0.5, false, int64(2)}, {0.25, false, int64(1)}, {0, false, int64(1)}, {1, false, int64(4)},
	} {
		assert.Equal(t, c.want, percentileOf(nil, vals, c.p, c.cont), "%v %v", c.p, c.cont)
	}
	assert.Nil(t, percentileOf(nil, nil, 0.5, true))
}

// A start node reached from many rows has its endpoint set swept once and
// reused; the answers are those of the unmemoised sweep, which a recursive
// filter forces.
func TestReachEndsMemoMatchesTheSweep(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, c := range []struct{ memo, swept string }{
		{
			"UNWIND range(1, 5) AS i MATCH (a:Asset {id: 'a'})-[:ConnectedViaSG*1..3]->(b) RETURN DISTINCT i, b.id ORDER BY i, b.id",
			"UNWIND range(1, 5) AS i MATCH (a:Asset {id: 'a'})-[:ConnectedViaSG*1..3 (r, n | WHERE n.id <> '')]->(b) RETURN DISTINCT i, b.id ORDER BY i, b.id",
		},
		{
			"MATCH (x:Asset), (a:Asset)-[:ConnectedViaSG*1..2]->(b) WITH x.id AS x, min(b.id) AS m, max(b.id) AS n RETURN x, m, n ORDER BY x",
			"MATCH (x:Asset), (a:Asset)-[:ConnectedViaSG*1..2 (r, n | WHERE n.id <> '')]->(b) WITH x.id AS x, min(b.id) AS m, max(b.id) AS n RETURN x, m, n ORDER BY x",
		},
		{
			"MATCH (x:Asset) WHERE EXISTS { MATCH (y:Asset)-[:ConnectedViaSG*1..3]->(:Asset {id: 'c'}) } RETURN x.id ORDER BY x.id",
			"MATCH (x:Asset) WHERE EXISTS { MATCH (y:Asset)-[:ConnectedViaSG*1..3 (r, n | WHERE n.id <> '')]->(:Asset {id: 'c'}) } RETURN x.id ORDER BY x.id",
		},
	} {
		got, want := run(t, cat, snap, c.memo, nil), run(t, cat, snap, c.swept, nil)
		require.Nil(t, got.err, c.memo)
		require.Nil(t, want.err, c.swept)
		require.NotEmpty(t, want.rows, c.swept)
		assert.Equal(t, want.rows, got.rows, c.memo)
	}
}
