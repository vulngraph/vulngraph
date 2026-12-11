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
