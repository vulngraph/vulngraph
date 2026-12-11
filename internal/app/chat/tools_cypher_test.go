package chat

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type rejectingCypher struct{ fakeDeps }

func (rejectingCypher) RunCypher(context.Context, string) (explore.Result, error) {
	return explore.Result{}, &explore.QueryRejection{Reason: "Binder exception"}
}

func TestValidateCypherChatTool(t *testing.T) {
	svc := NewService(nil, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithCypher(scalarCypher{})
	var names []string
	for _, tool := range svc.toolDefs() {
		names = append(names, tool.Name)
	}
	require.Contains(t, names, "validate_cypher")

	out, isErr := svc.callTool(context.Background(), "validate_cypher", `{"query":"MATCH (a:Asset) WHERE a.exposed = true RETURN a LIMIT 1"}`)
	require.False(t, isErr)
	var res struct {
		OK     bool `json:"ok"`
		Errors []struct {
			Code string `json:"code"`
			Hint string `json:"hint"`
		} `json:"errors"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	require.False(t, res.OK)
	require.Len(t, res.Errors, 1)
	require.Equal(t, cypherlint.CodeFlagComparedToBool, res.Errors[0].Code)
	require.Contains(t, res.Errors[0].Hint, "use = 1")

	out, isErr = svc.callTool(context.Background(), "validate_cypher", `{"query":"MATCH (a:Asset) RETURN a LIMIT 1"}`)
	require.False(t, isErr)
	require.JSONEq(t, `{"ok":true,"errors":[]}`, out)

	_, isErr = svc.callTool(context.Background(), "validate_cypher", `{}`)
	require.True(t, isErr)
}

// A run_cypher error carries the schema linter's hints for the query.
func TestRunCypherErrorCarriesHints(t *testing.T) {
	svc := NewService(nil, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithCypher(rejectingCypher{})
	out, isErr := svc.callTool(context.Background(), "run_cypher", `{"query":"MATCH (a:Assett) RETURN a LIMIT 1"}`)
	require.True(t, isErr)
	require.Contains(t, out, "Binder exception")
	require.Contains(t, out, `Schema check: line 1 col 10: node label "Assett" does not exist (did you mean Asset?)`)
}

func TestGetGraphSchemaChatTool(t *testing.T) {
	svc := NewService(nil, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithCypher(scalarCypher{})
	var names []string
	for _, tool := range svc.toolDefs() {
		names = append(names, tool.Name)
	}
	require.Contains(t, names, "get_graph_schema")

	out, isErr := svc.callTool(context.Background(), "get_graph_schema", `{"label":"PermissionSet"}`)
	require.False(t, isErr)
	require.Contains(t, out, "grants_admin INT32 0/1:")
	require.Contains(t, out, "(PermissionSet)-[:GrantsAdmin]->(CloudAccount)")

	out, isErr = svc.callTool(context.Background(), "get_graph_schema", `{}`)
	require.False(t, isErr)
	require.Equal(t, graphschema.Digest(), out)

	out, isErr = svc.callTool(context.Background(), "get_graph_schema", `{"label":"Nope"}`)
	require.True(t, isErr)
	require.Contains(t, out, "queryable labels: Asset")
}
