package graphnative

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A chain with an unread middle is expanded once per distinct live state:
// the rows reaching the walk collapse to their (a, c) pairs first.
func TestDedupePlacesTheWalkLast(t *testing.T) {
	cat := testCatalog(t)
	plan, err := Compile(t.Context(), cat, "MATCH (a:Asset)<-[:ConnectedViaSG]-(b:Asset)<-[:ConnectedViaSG]-(c {id: 'a'})-[:ConnectedViaSG*1..3]->(d) RETURN DISTINCT a.id, d.id", Options{})
	require.NoError(t, err)
	ms := plan.branches[0].stages[0].(*matchStage)
	require.True(t, ms.dedupe)
	p := ms.parts[0]
	o := p.order(2) // anchored at c, the id lookup
	require.Len(t, o.steps, 4)
	assert.Nil(t, p.rels[o.steps[1].rel].rec, "the fixed hops come first")
	assert.Nil(t, p.rels[o.steps[2].rel].rec)
	assert.NotNil(t, p.rels[o.steps[3].rel].rec, "the walk comes last")
	assert.Equal(t, []int{p.nodes[0].v.slot, p.nodes[2].v.slot}, sortedInts(o.live[3]), "before the walk only a and c are live")

	counted, err := Compile(t.Context(), cat, "MATCH (a:Asset)<-[:ConnectedViaSG]-(b:Asset)<-[:ConnectedViaSG]-(c {id: 'a'})-[:ConnectedViaSG*1..3]->(d) RETURN a.id, d.id, count(*)", Options{})
	require.NoError(t, err)
	assert.False(t, counted.branches[0].stages[0].(*matchStage).dedupe, "a count needs every row")
}

func sortedInts(s []int) []int {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

// DISTINCT applies after aggregation, so a projection that is DISTINCT and
// also counts rows sees every match: neither the dedupe nor a set walk may
// collapse the rows its aggregate counts. A variable read only inside a
// lambda keeps its rows apart, and a walk it reads keeps its value.
func TestDistinctAggregatesSeeEveryRow(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, tc := range []struct {
		q    string
		want []string
	}{
		{"MATCH (a)-[]->(b)-[]->(c) RETURN DISTINCT c.id AS c, count(*) AS n",
			[]string{"string(c) | int64(4)", "string(r2) | int64(1)"}},
		{"MATCH (a)-[]->(b)-[]->(c) WITH DISTINCT c.id AS c, count(*) AS n RETURN c, n",
			[]string{"string(c) | int64(4)", "string(r2) | int64(1)"}},
		{"MATCH (a)-[]->(b), (b)-[]->(c) RETURN DISTINCT c.id AS c, count(*) AS n",
			[]string{"string(c) | int64(4)", "string(r2) | int64(1)"}},
		{"MATCH (a)-[]->(b)-[]->(c) RETURN DISTINCT sum(1) AS n", []string{"int128(5)"}},
		{"MATCH (a)-[]->(b)-[]->(c) RETURN DISTINCT c.id, collect(a.id)",
			[]string{"string(c) | [string(a),string(a),string(b),string(c)]", "string(r2) | [string(a)]"}},
		{"MATCH (a)-[*1..2]->(c) RETURN DISTINCT c.id AS c, count(*) AS n",
			[]string{"string(b) | int64(2)", "string(r1) | int64(1)", "string(c) | int64(6)", "string(r2) | int64(2)"}},
		{"MATCH (a)-[]->(b)-[]->(c) RETURN DISTINCT list_transform([1], x -> a.id) AS l, c.id",
			[]string{"[string(a)] | string(c)", "[string(a)] | string(r2)", "[string(b)] | string(c)", "[string(c)] | string(c)"}},
		{"MATCH (a)-[r*1..2]->(c) RETURN DISTINCT c.id, list_transform([1], x -> size(rels(r))) AS l",
			[]string{"string(b) | [int64(1)]", "string(c) | [int64(2)]", "string(r1) | [int64(1)]", "string(r2) | [int64(2)]", "string(c) | [int64(1)]", "string(r2) | [int64(1)]"}},
	} {
		r := run(t, cat, snap, tc.q, nil)
		require.Nil(t, r.err, tc.q)
		assert.ElementsMatch(t, tc.want, r.rows, tc.q)
	}
}

// TestAggregateInsideLambdaIsRefused pins that a lambda body is not an
// aggregation site: the engine refuses these, so a made-up row would be wrong.
func TestAggregateInsideLambdaIsRefused(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, q := range []string{
		"UNWIND [1,2] AS y RETURN list_transform([1], x -> count(*))",
		"UNWIND [1,2] AS y RETURN list_transform([1], x -> sum(x))",
		"UNWIND [1,2] AS y RETURN list_filter([1], x -> count(*) > 0)",
		"UNWIND [1,2] AS y RETURN list_reduce([1], (acc, x) -> acc + sum(x))",
	} {
		r := run(t, cat, snap, q, nil)
		assert.NotNil(t, r.err, q)
	}
}
