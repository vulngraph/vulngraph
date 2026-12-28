package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// runsCountCypher answers the unconfirmed runs_image count with n, and every
// other query with nothing.
type runsCountCypher struct{ n int64 }

func (c runsCountCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	if q != explore.UnconfirmedRunsCountQuery {
		return explore.Result{}, nil
	}
	return explore.Result{Rows: []map[string]any{{"n": c.n}}}, nil
}

// A run_cypher query naming RunsImage or RunsImageAsset says how many of those
// edges are unconfirmed; one that does not, or a graph with none, says nothing.
func TestRunCypher_RunsImageQueryCarriesUnconfirmedNote(t *testing.T) {
	out := toolResult(t, cypherHandler(runsCountCypher{n: 3}), "run_cypher",
		map[string]any{"query": "MATCH (w:Asset)-[r:RunsImageAsset]->(i:Asset) RETURN w, r, i LIMIT 5"})
	require.Contains(t, out["warnings"], explore.UnconfirmedRunsNote(context.Background(), runsCountCypher{n: 3}))

	out = toolResult(t, cypherHandler(runsCountCypher{n: 3}), "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a LIMIT 5"})
	require.Nil(t, out["warnings"])
	out = toolResult(t, cypherHandler(runsCountCypher{}), "run_cypher",
		map[string]any{"query": "MATCH (w:K8sWorkload)-[r:RunsImage]->(i:Asset) RETURN w, r, i LIMIT 5"})
	// No runs note; this handler reads no cluster coverage, so the Kubernetes
	// answer says that is unknown.
	require.Equal(t, []any{asset.ClusterCoverageUnreadGap}, out["warnings"])
}
