package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

func TestFilterWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, question, query string
		want                  int
	}{
		{"no filter in the question", "which ec2 instances exist", `{"seed":{"types":["ec2_instance"]}}`, 0},
		{"exposure dropped", "Which EC2 instances are directly exposed to the internet?", `{"seed":{"types":["ec2_instance"]}}`, 1},
		{"exposure applied in cypher", "which EC2 instances are exposed to the internet",
			"MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'}) WHERE a.type = 'ec2_instance' RETURN a, r", 0},
		{"internet sentinel counts", "assets reachable from the internet", "MATCH (i:Asset {id: 'internet'})<-[r]-(a) RETURN a", 0},
		{"kev dropped", "show KEV assets", "MATCH (n:Asset) RETURN n", 1},
		{"kev applied", "show known exploited assets", "MATCH (n:Asset) WHERE n.has_kev = 1 RETURN n", 0},
		{"two dropped", "unencrypted buckets exposed to the internet", "MATCH (n:Asset) WHERE n.type = 's3_bucket' RETURN n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Len(t, filterWarnings(tc.question, tc.query), tc.want)
		})
	}
}

// A spec cannot filter seeds by a property: even one that traverses the
// exposure edge returns every seed it matched, so it is still warned about.
func TestSpecWarnings_ATraversalIsNotAFilter(t *testing.T) {
	q := "which ec2 instances are exposed to the internet"
	seedOnly := explore.GraphQuerySpec{Seed: explore.NodeMatch{Types: []string{"ec2_instance"}}}
	require.Len(t, specWarnings(q, seedOnly), 1)
	traversed := seedOnly
	traversed.Traverse = []explore.Traverse{{EdgeTypes: []string{"ExposedToInternet"}}}
	w := specWarnings(q, traversed)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "every seed")
	require.Empty(t, specWarnings("which ec2 instances exist", seedOnly))
}

// pathGraph translates to a fixed spec, or fails it with specErr, and answers
// the Cypher path with a fixed query.
type pathGraph struct {
	fakeGraph
	specErr error
	runErr  error
	cypher  string
}

func (g pathGraph) Translate(ctx context.Context, nl string) (explore.GraphQuerySpec, error) {
	if g.specErr != nil {
		return explore.GraphQuerySpec{}, g.specErr
	}
	return g.fakeGraph.Translate(ctx, nl)
}

func (g pathGraph) Run(ctx context.Context, spec explore.GraphQuerySpec) (explore.Result, error) {
	if g.runErr != nil {
		return explore.Result{}, g.runErr
	}
	return g.fakeGraph.Run(ctx, spec)
}

func (g pathGraph) TranslateAndRunCypher(context.Context, explore.CypherRunner, string, int, int) (explore.Result, string, error) {
	return explore.Result{Nodes: []explore.Node{{ID: "i-2"}}}, g.cypher, nil
}

type noopCypher struct{}

func (noopCypher) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	return explore.Result{}, nil
}

// Every graph_query answer says which path produced it and carries the query
// that ran, with a warning when the question's filter is not in it.
func TestGraphQuery_ReturnsWhatRan(t *testing.T) {
	const exposed = "Which EC2 instances are directly exposed to the internet?"
	call := func(g GraphExplorer) map[string]any {
		t.Helper()
		h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, g, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{})
		return fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": exposed}))
	}

	bfs := call(pathGraph{})
	require.Equal(t, pathSpec, bfs["translation_path"])
	require.Equal(t, []any{"ec2_instance"}, bfs["spec"].(map[string]any)["seed"].(map[string]any)["types"])
	require.NotContains(t, bfs, "cypher")
	require.Len(t, bfs["warnings"], 1, "the spec dropped the exposure filter")
	require.Len(t, bfs["nodes"], 1)

	for name, g := range map[string]pathGraph{
		"no spec":         {specErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, r"},
		"spec found none": {runErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, r"},
	} {
		t.Run(name, func(t *testing.T) {
			out := call(g)
			require.Equal(t, pathCypher, out["translation_path"])
			require.Equal(t, g.cypher, out["cypher"])
			require.NotEmpty(t, out["spec_skipped"])
			require.NotContains(t, out, "spec")
			require.NotContains(t, out, "warnings", "the cypher applies the exposure filter")
		})
	}

	dropped := call(pathGraph{specErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset) WHERE a.type = 'ec2_instance' RETURN a"})
	require.Len(t, dropped["warnings"], 1)
}
