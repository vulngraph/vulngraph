package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func profileRequest(t *testing.T, h *Handler, ctx context.Context, url, header, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(body)).WithContext(ctx)
	if header != "" {
		req.Header.Set("X-Vulngraph-MCP-Profile", header)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func profileRPC(t *testing.T, rec *httptest.ResponseRecorder) rpcResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	var resp rpcResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func TestProfilesNarrowListAndCalls(t *testing.T) {
	h := everyToolHandler()
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	full := profileRequest(t, h, viewerCtx(), "/api/mcp", "", list)
	contextList := profileRequest(t, h, viewerCtx(), "/api/mcp?profile=context", "", list)
	fullResp := profileRPC(t, full)
	ctxResp := profileRPC(t, contextList)
	require.Nil(t, fullResp.Error)
	require.Nil(t, ctxResp.Error)
	want, ok := ProfileTools("context")
	require.True(t, ok)
	require.Len(t, want, 12)
	assert.ElementsMatch(t, want, toolNames(ctxResp), "the fully wired handler must register every context tool")
	for _, name := range toolNames(ctxResp) {
		require.Contains(t, want, name)
		require.True(t, h.tools[name].Annotations.ReadOnlyHint, name)
	}
	require.LessOrEqual(t, contextList.Body.Len()*100, full.Body.Len()*30, "context must reduce the serialized tools/list by at least 70%%")

	for _, name := range []string{"execute_action", "propose_knowledge", "suppress_finding", "add_note"} {
		resp := profileRPC(t, profileRequest(t, h, adminCtx(), "/api/mcp", "context", toolCall(t, name, nil)))
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeForbidden, resp.Error.Code, name)
	}

	limited := limitedCtx(auth.CredentialLimits{Tools: []string{"list_findings", "add_note"}})
	resp := profileRPC(t, profileRequest(t, h, limited, "/api/mcp?profile=context", "", list))
	require.Equal(t, []string{"list_findings"}, toolNames(resp))
	resp = profileRPC(t, profileRequest(t, h, limited, "/api/mcp?profile=context", "", toolCall(t, "search_assets", nil)))
	require.Equal(t, codeForbidden, resp.Error.Code)
	resp = profileRPC(t, profileRequest(t, h, limited, "/api/mcp?profile=triage", "", list))
	require.ElementsMatch(t, []string{"list_findings", "add_note"}, toolNames(resp))

	developer, ok := ProfileTools("developer")
	require.True(t, ok)
	require.Len(t, developer, 11)
	resp = profileRPC(t, profileRequest(t, h, adminCtx(), "/api/mcp?profile=developer", "", list))
	require.ElementsMatch(t, developer, toolNames(resp))
	triage, _ := ProfileTools("triage")
	require.Contains(t, triage, "propose_code_fix")
	require.Contains(t, triage, "link_pull_request")
}

func TestProfilesInvalidAndCopies(t *testing.T) {
	h := everyToolHandler()
	for _, url := range []string{"/api/mcp?profile=unknown", "/api/mcp?profile=", "/api/mcp?profile=full&profile=context"} {
		r := profileRequest(t, h, viewerCtx(), url, "", `{}`)
		require.Equal(t, http.StatusBadRequest, r.Code)
		require.Contains(t, r.Body.String(), "full, context, triage, developer")
	}
	r := profileRequest(t, h, viewerCtx(), "/api/mcp", "other", `{}`)
	require.Equal(t, http.StatusBadRequest, r.Code)
	_, ok := ProfileTools("other")
	require.False(t, ok)
	full, ok := ProfileTools("full")
	require.True(t, ok)
	require.Nil(t, full)
	one, _ := ProfileTools("context")
	one[0] = "modified"
	two, _ := ProfileTools("context")
	require.NotEqual(t, one[0], two[0])
	one, _ = ProfileTools("developer")
	one[0] = "modified"
	two, _ = ProfileTools("developer")
	require.NotEqual(t, one[0], two[0])
}
