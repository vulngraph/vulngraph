package graphstore

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// ladybugValueFixture builds a fresh value tree each call: neutralValue converts
// lists and maps in place.
func ladybugValueFixture() map[string]any {
	a := ladybug.Node{ID: ladybug.InternalID{TableID: 0, Offset: 3}, Label: "Asset", Properties: map[string]any{"id": "i-1", "score": int32(70)}}
	b := ladybug.Node{ID: ladybug.InternalID{TableID: 2, Offset: 9}, Label: "IamRole", Properties: map[string]any{"id": "role-1"}}
	r := ladybug.Relationship{ID: ladybug.InternalID{TableID: 11, Offset: 4}, SourceID: a.ID, DestinationID: b.ID, Label: "ExecutesAs", Properties: map[string]any{"via": "profile"}}
	return map[string]any{
		"node": a,
		"rel":  r,
		"path": ladybug.RecursiveRelationship{Nodes: []ladybug.Node{a, b}, Relationships: []ladybug.Relationship{r}},
		"id":   ladybug.InternalID{TableID: 1, Offset: 2},
		"list": []any{a, int64(1), "x", []any{r}},
		"map":  map[string]any{"k": b, "n": nil},
		"pairs": []ladybug.MapItem{
			{Key: "k", Value: a},
			{Key: int64(2), Value: []any{b}},
		},
	}
}

// Result rows cross the worker RPC as JSON and are hashed for saved-query
// detection keys, so converting the binding's values to explore's must not
// change a byte of their JSON or of their printed form.
func TestNeutralValuesEncodeLikeLadybugValues(t *testing.T) {
	for col, raw := range ladybugValueFixture() {
		neutral := neutralValue(ladybugValueFixture()[col])
		want, err := json.Marshal(raw)
		require.NoError(t, err)
		got, err := json.Marshal(neutral)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(got), col)
		assert.Equal(t, string(want), string(got), "%s: field order must match too", col)
		assert.Equal(t, fmt.Sprint(raw), fmt.Sprint(neutral), col)
	}
	_, isNode := neutralValue(ladybugValueFixture()["list"]).([]any)[0].(explore.NodeValue)
	assert.True(t, isNode, "a node nested in a list is converted")
}

// The scalar rows execCypher returns from a real Ladybug query hold explore
// values that encode exactly as the binding's raw row did.
func TestExecCypherRowsEncodeLikeTheEngineRow(t *testing.T) {
	s, wc := openSeededGraph(t)
	const q = `MATCH (a:Asset {id: 'a1'})-[r]->(b:Asset) RETURN collect(a) AS ns, collect(r) AS rs, {k: b.id} AS m`

	res, err := wc.Query(q)
	require.NoError(t, err)
	defer res.Close()
	require.True(t, res.HasNext())
	tup, err := res.Next()
	require.NoError(t, err)
	defer tup.Close()
	raw, err := tup.GetAsMap()
	require.NoError(t, err)

	got, err := s.RunCypherBudget(context.Background(), q, DefaultBudget)
	require.NoError(t, err)
	require.Len(t, got.Rows, 1)
	want, err := json.Marshal(raw)
	require.NoError(t, err)
	have, err := json.Marshal(got.Rows[0])
	require.NoError(t, err)
	assert.Equal(t, string(want), string(have))
	ns, ok := got.Rows[0]["ns"].([]any)
	require.True(t, ok)
	require.Len(t, ns, 1)
	assert.IsType(t, explore.NodeValue{}, ns[0])
}
