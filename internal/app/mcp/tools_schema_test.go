package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

func toolResult(t *testing.T, h *Handler, name string, args map[string]any) map[string]any {
	t.Helper()
	resp := rpc(t, h, toolCall(t, name, args))
	require.Nil(t, resp.Error, "%v", resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	body := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text), promptfence.Open), promptfence.Close)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(body)), &out))
	return out
}

func TestGetGraphSchemaTool(t *testing.T) {
	h := newHandler()
	out := toolResult(t, h, toolGetGraphSchema, map[string]any{})
	require.Equal(t, graphschema.Digest(), out["schema"])

	out = toolResult(t, h, toolGetGraphSchema, map[string]any{"format": "json"})
	fp, err := graphschema.Fingerprint()
	require.NoError(t, err)
	require.Equal(t, fp, out["fingerprint"])
	require.Len(t, out["nodes"], len(graphschema.NodeLabels))

	out = toolResult(t, h, toolGetGraphSchema, map[string]any{"label": "iamrole"})
	require.Contains(t, out["schema"], "trust_entry STRING:")

	out = toolResult(t, h, toolGetGraphSchema, map[string]any{"label": "Group", "format": "json"})
	label := out["label"].(map[string]any)
	require.Equal(t, "`Group`", label["cypher"])
	for _, r := range out["rels"].([]any) {
		rel := r.(map[string]any)
		require.True(t, rel["from"] == "Group" || rel["to"] == "Group", rel["name"])
	}

	for _, args := range []map[string]any{{"label": "Nope"}, {"format": "xml"}} {
		resp := rpc(t, h, toolCall(t, toolGetGraphSchema, args))
		require.NotNil(t, resp.Error)
		require.Equal(t, codeInvalidParams, resp.Error.Code)
	}
}

func TestListGraphExamplesTool(t *testing.T) {
	named := graphschema.Example{ID: "named_one", Title: "named_one", Category: "Named queries", Cypher: "MATCH (a:Asset) RETURN a LIMIT 1", Source: graphschema.ExampleSourceNamedQuery}
	h := newHandler().WithGraphExamples(append(graphschema.CypherExamples(), named))

	out := toolResult(t, h, toolListGraphExample, map[string]any{})
	require.EqualValues(t, len(graphschema.CypherExamples())+1, out["count"])

	out = toolResult(t, h, toolListGraphExample, map[string]any{"category": "named queries"})
	require.EqualValues(t, 1, out["count"])
	require.Equal(t, "named_query", out["examples"].([]any)[0].(map[string]any)["source"])

	out = toolResult(t, h, toolListGraphExample, map[string]any{"text": "CANASSUME"})
	require.Greater(t, out["count"], 0.0)
	for _, e := range out["examples"].([]any) {
		require.Contains(t, strings.ToLower(e.(map[string]any)["cypher"].(string)+e.(map[string]any)["title"].(string)+e.(map[string]any)["description"].(string)), "canassume")
	}
	out = toolResult(t, h, toolListGraphExample, map[string]any{"text": "zzz-no-match"})
	require.EqualValues(t, 0, out["count"])
	require.Empty(t, out["examples"])

	// Unwired, the catalogue alone.
	out = toolResult(t, newHandler(), toolListGraphExample, map[string]any{})
	require.EqualValues(t, len(graphschema.CypherExamples()), out["count"])
}

func TestInitializeAdvertisesResources(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	require.Nil(t, resp.Error)
	result := resp.Result.(map[string]any)
	caps := result["capabilities"].(map[string]any)
	require.Contains(t, caps, "tools")
	require.Contains(t, caps, "resources")
	instructions := result["instructions"].(string)
	require.Contains(t, instructions, "get_graph_schema")
	require.Contains(t, instructions, "validate_cypher before run_cypher")
}

func TestResourcesListAndRead(t *testing.T) {
	h := newHandler()
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
	require.Nil(t, resp.Error)
	var uris []string
	for _, r := range resp.Result.(map[string]any)["resources"].([]any) {
		uris = append(uris, r.(map[string]any)["uri"].(string))
	}
	require.Equal(t, []string{resourceSchemaDigest, resourceSchemaJSON, resourceExamples}, uris)

	read := func(uri string) map[string]any {
		resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"`+uri+`"}}`)
		require.Nil(t, resp.Error, uri)
		return resp.Result.(map[string]any)["contents"].([]any)[0].(map[string]any)
	}
	c := read(resourceSchemaDigest)
	require.Equal(t, "text/markdown", c["mimeType"])
	require.Equal(t, graphschema.Digest(), c["text"])

	c = read(resourceSchemaJSON)
	require.Equal(t, "application/json", c["mimeType"])
	export, err := graphschema.ExportJSON()
	require.NoError(t, err)
	require.Equal(t, string(export), c["text"])

	c = read(resourceExamples)
	var ex struct {
		Examples []graphExample `json:"examples"`
	}
	require.NoError(t, json.Unmarshal([]byte(c["text"].(string)), &ex))
	require.Len(t, ex.Examples, len(graphschema.CypherExamples()))

	resp = rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"vulngraph://nope"}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeResourceNotFound, resp.Error.Code)
	resp = rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}`)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	resp = rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"resources/subscribe","params":{}}`)
	require.Equal(t, codeMethodNotFound, resp.Error.Code)
}

func TestResourcesRefusedToInventoryKey(t *testing.T) {
	h := newHandler()
	ctx := inventoryKeyCtx("inventory", auth.RoleAdmin)
	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
	require.Nil(t, resp.Error)
	require.Empty(t, resp.Result.(map[string]any)["resources"])
	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"`+resourceSchemaDigest+`"}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeForbidden, resp.Error.Code)
}
