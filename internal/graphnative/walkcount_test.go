package graphnative

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A counted walk answers exactly what enumerating every walk answers, in
// the same group order. Each query is run as written (its COUNTs take
// weighted rows) and with every COUNT spelled as size(collect(...)), which
// is not a COUNT and so enumerates each walk as its own row.
func TestCountedWalkMatchesEnumeration(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, q := range []string{
		"MATCH (a)-[*1..3]-(b) RETURN a.id, count(*)",
		"MATCH (a)-[*1..3]->(b) RETURN b.id, count(*)",
		"MATCH (a)<-[*2..4]-(b) RETURN a.id, b.id, count(*)",
		"MATCH (a)-[*0..2]-(b) RETURN a.id, count(*)",
		"MATCH (a:Asset)-[*1..3]-(b) RETURN count(*)",
		"MATCH (a)-[:ConnectedViaSG*1..5]-(b) RETURN a.id, count(*)",
		"MATCH (a)-[*1..3]-(b) RETURN a.id, count(b.name)",
		"MATCH (a)-[*1..3]-(b) RETURN a.id, count(DISTINCT b.id)",
		"MATCH (a)-[*1..2]-(b)-[*1..2]-(c) RETURN a.id, c.id, count(*)",
		"MATCH (a)-[*1..2]-(b)-[:HasRole]->(r) RETURN r.id, count(*)",
		"MATCH (a)-[*1..3]-(b) WITH a, b WHERE b.id <> 'c' RETURN a.id, count(*)",
		"MATCH (a)-[*1..2]-(b) WITH a.id AS k MATCH (x)-[*1..2]-(y) RETURN k, count(*)",
		"MATCH (a)-[*1..3 (r, n | WHERE n.id <> 'b')]-(b) RETURN a.id, count(*)",
		"MATCH (a {id: 'a'})-[*1..3]-(b) RETURN b.id, count(*)",
		"MATCH (a) OPTIONAL MATCH (a)-[*2..3]->(b) RETURN a.id, count(*)",
	} {
		t.Run(q, func(t *testing.T) {
			counted := run(t, cat, snap, q, nil)
			require.Nil(t, counted.err, q)
			enumerated := run(t, cat, snap, enumerating(q), nil)
			require.Nil(t, enumerated.err, enumerating(q))
			assert.Equal(t, enumerated.rows, counted.rows)
		})
	}
}

// enumerating spells q's COUNTs as aggregates that are not COUNT.
func enumerating(q string) string {
	r := strings.NewReplacer(
		"count(*)", "size(collect(1))",
		"count(b.name)", "size(collect(b.name))",
		"count(DISTINCT b.id)", "size(collect(DISTINCT b.id))",
	)
	return r.Replace(q)
}

// The COUNT subquery counts walks, which the weighted rows carry into its
// emitted count. testGraph's walks from a, undirected: a-b twice, then b-c,
// c's self-loop both ways, and back along every edge.
func TestCountedWalkCountSubquery(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	counted := run(t, cat, snap, "MATCH (a {id: 'a'}) RETURN COUNT { MATCH (a)-[*1..2]-(b) }", nil)
	require.Nil(t, counted.err)
	listed := run(t, cat, snap, "MATCH (a {id: 'a'})-[*1..2]-(b) RETURN size(collect(1))", nil)
	require.Nil(t, listed.err)
	assert.Equal(t, listed.rows, counted.rows)
}

// A walk that is read, a path, or a consumer that reads rows one by one
// still enumerates: the rows differ, or their order is the answer.
func TestCountedWalkOnlyUnderCounts(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	listed := run(t, cat, snap, "MATCH (a {id: 'a'})-[*1..2]-(b) RETURN b.id", nil)
	require.Nil(t, listed.err)
	counted := run(t, cat, snap, "MATCH (a {id: 'a'})-[*1..2]-(b) RETURN count(*)", nil)
	require.Nil(t, counted.err)
	require.Len(t, counted.rows, 1)
	assert.Equal(t, counted.rows[0], render(int64(len(listed.rows))))
}
