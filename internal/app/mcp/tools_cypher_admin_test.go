package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// censusGraph is an explorer whose identity census reads admins.
type censusGraph struct {
	fakeGraph
	admins explore.AdminUnconfirmed
}

func (g censusGraph) UnconfirmedAdmins(context.Context) explore.AdminUnconfirmed { return g.admins }

// An empty admin answer from run_cypher, a worked example's included, says
// how many principals its filter could not match, with the identity census's
// own numbers and reasons, or that the census could not be read; a query
// without the admin filter carries no such note. The example answer used to
// name 31 SCP-gated roles while the census reported 63 unconfirmed.
func TestRunCypher_AdminFilterCarriesUnconfirmedNote(t *testing.T) {
	escalating := graphschema.Example{ID: "roles-escalating-to-admin", Title: "Roles that can escalate to admin",
		Cypher: "MATCH (a:IamRole)-[r:CanEscalateTo|CanAssume]->(t:IamRole)\nWHERE t.admin_known = 1 AND t.is_admin = 1\nRETURN a, r, t LIMIT 50"}
	handler := func(a explore.AdminUnconfirmed) *Handler {
		return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, censusGraph{admins: a}, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{}).WithGraphExamples([]graphschema.Example{escalating})
	}
	census := explore.AdminUnconfirmed{Known: true, AdminCounts: explore.AdminCounts{
		Unconfirmed: map[string]int{"grant_unresolved": 32, "scps_unread": 31},
		Unknown:     map[string]int{"not_evaluated": 495, "policies_unread": 13},
	}}
	h := handler(census)
	out := toolResult(t, h, "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	require.Contains(t, out["warnings"], census.Note())
	note := census.Note()
	require.Contains(t, note, "63 AWS roles and users whose policies grant admin while their admin is unconfirmed (grant_unresolved 32, scps_unread 31)")
	require.Contains(t, note, "the admin status of 508 AWS roles and users is not established (not_evaluated 495, policies_unread 13)")

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) WHERE r.is_admin = 1 RETURN r"})
	require.Contains(t, out["warnings"], note)

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) WHERE r.name = 'is_admin' RETURN r"})
	require.Nil(t, out["warnings"], "a literal is no admin filter")

	out = toolResult(t, handler(explore.AdminUnconfirmed{}), "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	require.Contains(t, out["warnings"], explore.AdminUnconfirmed{}.Note(), "an unread census is said, never zero")

	out = toolResult(t, handler(explore.AdminUnconfirmed{Known: true}), "run_cypher", map[string]any{"example_id": "roles-escalating-to-admin"})
	require.Nil(t, out["warnings"], "nothing unconfirmed, nothing to say")
}
