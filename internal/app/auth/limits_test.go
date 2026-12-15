package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func TestCredentialLimitsValidate(t *testing.T) {
	known := func(name string) bool { return name == "run_cypher" || name == "list_findings" }
	many := make([]string, MaxLimitEntries+1)
	for i := range many {
		many[i] = "run_cypher"
	}
	for _, c := range []struct {
		name string
		l    CredentialLimits
		ok   bool
	}{
		{"unlimited", CredentialLimits{}, true},
		{"tools", CredentialLimits{Tools: []string{"run_cypher"}}, true},
		{"accounts", CredentialLimits{Accounts: []string{"123456789012", "my-project"}}, true},
		{"skills", CredentialLimits{Skills: []string{"find-fix-location", "a1"}}, true},
		{"empty skills is refused, not nothing", CredentialLimits{Skills: []string{}}, false},
		{"skill name in capitals", CredentialLimits{Skills: []string{"Find"}}, false},
		{"skill name with a space", CredentialLimits{Skills: []string{"a b"}}, false},
		{"skill name too long", CredentialLimits{Skills: []string{strings.Repeat("a", 65)}}, false},
		{"empty tools is refused, not nothing", CredentialLimits{Tools: []string{}}, false},
		{"empty accounts is refused, not nothing", CredentialLimits{Accounts: []string{}}, false},
		{"unknown tool", CredentialLimits{Tools: []string{"drop_database"}}, false},
		{"too many", CredentialLimits{Tools: many}, false},
		{"blank account", CredentialLimits{Accounts: []string{""}}, false},
		{"account with a space", CredentialLimits{Accounts: []string{"a b"}}, false},
		{"account with a control character", CredentialLimits{Accounts: []string{"a\x00b"}}, false},
	} {
		err := c.l.Validate(known)
		if c.ok {
			assert.NoError(t, err, c.name)
		} else {
			assert.ErrorIs(t, err, ErrInvalidLimits, c.name)
		}
	}
	assert.ErrorIs(t, CredentialLimits{Tools: []string{"run_cypher"}}.Validate(nil), ErrInvalidLimits, "no tool list means no tool is known")

	n := CredentialLimits{Tools: []string{" run_cypher", "list_findings", "run_cypher"}}.Normalize()
	assert.Equal(t, []string{"list_findings", "run_cypher"}, n.Tools)
	assert.Nil(t, n.Accounts, "nil stays unlimited")
	assert.True(t, n.AllowsTool("run_cypher"))
	assert.False(t, n.AllowsTool("execute_action"))
	assert.True(t, CredentialLimits{}.AllowsTool("execute_action"))

	s := CredentialLimits{Skills: []string{" b", "a", "b"}}.Normalize()
	assert.Equal(t, []string{"a", "b"}, s.Skills)
	assert.Nil(t, s.Tools, "nil stays unlimited")
	assert.True(t, s.AllowsSkill("a"))
	assert.False(t, s.AllowsSkill("c"))
	assert.True(t, CredentialLimits{}.AllowsSkill("c"), "no skill list is every skill")
	assert.True(t, s.Limited(), "a skill limit alone makes a credential limited")
	assert.False(t, CredentialLimits{}.Limited())
}

// A limited credential reaches only the MCP endpoint, and its account limit
// is on the request's context there.
func TestRequireAuth_LimitedCredentialIsConfinedToMCP(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	h := NewHandler(NewService(newFakeRepo())).WithAPIKeys(fakeKeys{
		"gph_scoped": {ID: "k1", UserID: "u1", Scope: "read", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp,
			Limits: CredentialLimits{Accounts: []string{"111"}}},
		"gph_tools": {ID: "k2", UserID: "u1", Scope: "read", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp,
			Limits: CredentialLimits{Tools: []string{"run_cypher"}}},
		"gph_skills": {ID: "k4", UserID: "u1", Scope: "read", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp,
			Limits: CredentialLimits{Skills: []string{"find-fix-location"}}},
		"gph_plain": {ID: "k3", UserID: "u1", Scope: "read", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp},
	})
	run := func(key, pattern, method, path string) (int, estatescope.Scope, bool) {
		var scope estatescope.Scope
		var scoped bool
		mux := http.NewServeMux()
		mux.HandleFunc(pattern, h.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			scope, scoped = estatescope.From(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, scope, scoped
	}

	code, scope, scoped := run("gph_scoped", "POST /api/mcp", http.MethodPost, "/api/mcp")
	require.Equal(t, http.StatusOK, code)
	require.True(t, scoped)
	assert.Equal(t, []string{"111"}, scope.Accounts())

	code, _, scoped = run("gph_tools", "POST /api/mcp", http.MethodPost, "/api/mcp")
	require.Equal(t, http.StatusOK, code)
	assert.False(t, scoped, "a tool limit alone does not limit the accounts")

	for _, key := range []string{"gph_scoped", "gph_tools", "gph_skills"} {
		code, _, _ = run(key, "GET /api/findings", http.MethodGet, "/api/findings")
		assert.Equal(t, http.StatusForbidden, code, "%s on REST", key)
		code, _, _ = run(key, "POST /api/graph/cypher", http.MethodPost, "/api/graph/cypher")
		assert.Equal(t, http.StatusForbidden, code, "%s on REST Cypher", key)
	}
	code, _, scoped = run("gph_plain", "GET /api/findings", http.MethodGet, "/api/findings")
	assert.Equal(t, http.StatusOK, code)
	assert.False(t, scoped)
}

// With MCP OAuth on, a 401 on the MCP endpoint names the resource metadata
// (RFC 9728 section 5.1); other routes and an off server send no challenge.
// An OAuth token reaches only the MCP endpoint, even with no limits.
func TestRequireAuth_MCPOAuthChallengeAndConfinement(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	tokens := fakeKeys{"gpo_tok": {ID: "g1", UserID: "u1", Scope: "read", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp, OAuthGrantID: "g1"}}
	run := func(h *Handler, key, pattern, method, path string) *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		mux.HandleFunc(pattern, h.RequireAuth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req := httptest.NewRequest(method, path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	on := NewHandler(NewService(newFakeRepo())).WithOAuthTokens(tokens, "https://vg.example/.well-known/oauth-protected-resource/api/mcp")

	rec := run(on, "", "POST /api/mcp", http.MethodPost, "/api/mcp")
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, `Bearer resource_metadata="https://vg.example/.well-known/oauth-protected-resource/api/mcp", scope="vulngraph:read vulngraph:write vulngraph:admin"`, rec.Header().Get("WWW-Authenticate"))
	rec = run(on, "gpo_unknown", "POST /api/mcp", http.MethodPost, "/api/mcp")
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
	rec = run(on, "", "GET /api/findings", http.MethodGet, "/api/findings")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "only the MCP endpoint challenges")
	rec = run(NewHandler(NewService(newFakeRepo())), "", "POST /api/mcp", http.MethodPost, "/api/mcp")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "no challenge while MCP OAuth is off")

	assert.Equal(t, http.StatusOK, run(on, "gpo_tok", "POST /api/mcp", http.MethodPost, "/api/mcp").Code)
	assert.Equal(t, http.StatusForbidden, run(on, "gpo_tok", "GET /api/findings", http.MethodGet, "/api/findings").Code,
		"an OAuth token was issued for the MCP endpoint alone")
	assert.Equal(t, http.StatusUnauthorized, run(NewHandler(NewService(newFakeRepo())), "gpo_tok", "POST /api/mcp", http.MethodPost, "/api/mcp").Code,
		"with MCP OAuth off a gpo_ token is not accepted")
}
