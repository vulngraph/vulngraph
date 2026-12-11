package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// TestDemoGraphIsFresh fails when website/demo-graph.json is stale relative to
// the demo connector, the correlation rules or the schema registry.
func TestDemoGraphIsFresh(t *testing.T) {
	want, err := render(t.Context())
	require.NoError(t, err)
	got, err := os.ReadFile("../../" + outputPath)
	require.NoError(t, err, "generated file missing — run `go run ./cmd/site-demo-gen`")
	require.Equal(t, string(want), string(got), outputPath+" is stale — run `go run ./cmd/site-demo-gen`")
}

// Each pattern restates its example's query; a rel it walks that the Cypher
// does not name means the highlight no longer answers the question shown.
func TestQuestionPatternsMatchTheirCypher(t *testing.T) {
	cypher := map[string]string{}
	for _, ex := range graphschema.CypherExamples() {
		cypher[ex.ID] = ex.Cypher
	}
	for _, p := range patterns {
		require.Contains(t, cypher, p.example)
		for _, s := range p.steps[1:] {
			for _, rel := range s.rels {
				require.Truef(t, strings.Contains(cypher[p.example], ":"+rel) || strings.Contains(cypher[p.example], "|"+rel),
					"%s walks %s, which its Cypher does not name", p.example, rel)
			}
		}
	}
}

// The demo shows only what the pipeline computes from collected data: every
// edge names its producer and its rel table, and no node carries a score.
func TestDemoGraphIsTraceable(t *testing.T) {
	b, err := render(t.Context())
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(b, &doc))
	ids := map[string]bool{}
	for _, n := range doc["nodes"].([]any) {
		node := n.(map[string]any)
		require.NotContains(t, node, "score")
		ids[node["id"].(string)] = true
	}
	for _, e := range doc["edges"].([]any) {
		edge := e.(map[string]any)
		require.True(t, ids[edge["src"].(string)] && ids[edge["dst"].(string)], "edge %v leaves the graph", edge)
		require.NotEmpty(t, edge["source"])
		rel, ok := graphschema.RelByName(edge["rel"].(string))
		require.True(t, ok && rel.Loaded, "edge %v is on an unloaded rel", edge)
	}
	require.NotEmpty(t, doc["questions"])
}
