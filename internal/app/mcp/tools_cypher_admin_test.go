package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// adminCountCypher answers the unconfirmed-admin count with roles, and every
// other query with nothing.
type adminCountCypher struct {
	roles int64
	err   error
}

func (c adminCountCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	if q != explore.AdminUnconfirmedCountQuery {
		return explore.Result{}, nil
	}
	if c.err != nil {
		return explore.Result{}, c.err
	}
	return explore.Result{Rows: []map[string]any{{"type": "iam_role", "n": c.roles}}}, nil
}

// An empty admin answer from run_cypher, a worked example's included, says
// how many principals its filter could not match because their admin is
// unconfirmed, or that the count could not be read; a query without the
// admin filter carries no such note.
func TestRunCypher_AdminFilterCarriesUnconfirmedNote(t *testing.T) {
	escalating := graphschema.Example{ID: "roles-escalating-to-admin", Title: "Roles that can escalate to admin",
		Cypher: "MATCH (a:IamRole)-[r:CanEscalateTo|CanAssume]->(t:IamRole)\nWHERE t.admin_known = 1 AND t.is_admin = 1\nRETURN a, r, t LIMIT 50"}

	h := cypherHandler(adminCountCypher{roles: 31}).WithGraphExamples([]graphschema.Example{escalating})
	out := toolResult(t, h, "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	note := explore.AdminUnconfirmed{Known: true, Roles: 31}.Note()
	require.Contains(t, out["warnings"], note)

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) WHERE r.is_admin = 1 RETURN r"})
	require.Contains(t, out["warnings"], note)

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) WHERE r.name = 'is_admin' RETURN r"})
	require.Nil(t, out["warnings"], "a literal is no admin filter")

	h = cypherHandler(adminCountCypher{err: context.DeadlineExceeded}).WithGraphExamples([]graphschema.Example{escalating})
	out = toolResult(t, h, "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	require.Contains(t, out["warnings"], explore.AdminUnconfirmed{}.Note(), "an unread count is said, never zero")

	h = cypherHandler(adminCountCypher{}).WithGraphExamples([]graphschema.Example{escalating})
	out = toolResult(t, h, "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	require.Nil(t, out["warnings"], "nothing unconfirmed, nothing to say")
}
