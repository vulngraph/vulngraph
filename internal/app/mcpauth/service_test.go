package mcpauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func TestCanonicalIssuer(t *testing.T) {
	for raw, want := range map[string]string{
		"https://Vulngraph.Example/": "https://vulngraph.example",
		"https://vg.example/base":    "",
		"http://localhost:8080":      "http://localhost:8080",
		"http://127.0.0.1:8080/":     "http://127.0.0.1:8080",
		"http://vg.example":          "",
		"https://vg.example/?x=1":    "",
		"https://user:pw@vg.example": "",
		"vg.example":                 "",
		"https://vg.example/#frag":   "",
		"ftp://vg.example":           "",
	} {
		got, err := canonicalOrigin(raw)
		if want == "" {
			assert.Error(t, err, raw)
			continue
		}
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
}

func TestRedirectURIs(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://client.example/cb":                              true,
		"http://localhost:33418/cb":                              true,
		"http://127.0.0.1/callback":                              true,
		"http://[::1]:9000/cb":                                   true,
		"http://client.example/cb":                               false,
		"https://client.example/cb#frag":                         false,
		"https://u:p@client.example/cb":                          false,
		"javascript:alert(1)":                                    false,
		"/relative":                                              false,
		"cursor://anysphere.cursor-retrieval/oauth/callback":     true,
		"vscode://vscode.github-authentication/did-authenticate": true,
		"vscode-insiders://cb":                                   true,
		"windsurf://codeium.windsurf/cb":                         true,
		"claude://claude.ai/mcp/cb":                              true,
		"zed://cb":                                               true,
		"com.example.app:/oauth2redirect":                        true, // RFC 8252 section 7.1, hostless
		"com.example.app://cb":                                   true,
		"com.example.app:cb":                                     false, // opaque, no path
		"com..app:/cb":                                           false,
		"https:/cb":                                              false,
		"https://":                                               false,
		"vbscript:msgbox":                                        false,
		"file:///etc/passwd":                                     false,
		"data:text/html,x":                                       false,
		"smb://attacker.example/share":                           false,
		"search-ms://query=x":                                    false,
		"search://query=x":                                       false,
		"ms-msdt://id":                                           false,
		"ms-settings://x":                                        false,
		"x-safari-https://evil.example/cb":                       false,
		"microsoft-edge://evil.example/cb":                       false,
		"intent://evil.example/cb":                               false,
		"jar://evil.example/cb":                                  false,
		"view-source://evil.example/cb":                          false,
		"mk://x/y":                                               false,
		"its://x/y":                                              false,
		"res://x/y":                                              false,
		"shell://x/y":                                            false,
		"evil://localhost/cb":                                    false,
		"x-apple.systempreferences:/x":                           false,
		"microsoft.windows.camera:/x":                            false,
		"ms-settings.app:/x":                                     false,
		"x-safari-https.example:/x":                              false,
	} {
		assert.Equal(t, ok, validRedirectURI(raw, nil) == nil, raw)
	}
	reg := []string{"https://client.example/cb", "http://127.0.0.1:5000/cb"}
	assert.Equal(t, "https://client.example/cb", registeredRedirect(reg, "https://client.example/cb"))
	assert.Empty(t, registeredRedirect(reg, "https://client.example/cb/"), "exact match only")
	assert.Empty(t, registeredRedirect(reg, "https://client.example/cb?x=1"))
	assert.Equal(t, "http://127.0.0.1:61234/cb", registeredRedirect(reg, "http://127.0.0.1:61234/cb"), "a loopback redirect may use any port (RFC 8252)")
	assert.Empty(t, registeredRedirect(reg, "http://127.0.0.1:61234/other"))
	assert.Empty(t, registeredRedirect(reg, "http://localhost:5000/cb"), "a loopback host is matched as registered")
	for _, uri := range []string{"http://user@127.0.0.1:61234/cb", "http://127.0.0.1:61234/cb#fragment", "http://127.0.0.1:61234/cb?", "http://127.0.0.1:65536/cb", "http://127.0.0.1:0/cb"} {
		assert.Empty(t, registeredRedirect(reg, uri), uri)
	}
	assert.Equal(t, "http://[::1]:54321/cb", registeredRedirect([]string{"http://[::1]/cb"}, "http://[::1]:54321/cb"))

}

func TestRoleFromScope(t *testing.T) {
	for scope, want := range map[string]Role{
		"": RoleRead, ScopeRead: RoleRead, ScopeWrite: RoleWrite, ScopeAdmin: RoleAdmin,
		ScopeRead + " " + ScopeAdmin: RoleAdmin, ScopeWrite + " " + ScopeRead: RoleWrite,
	} {
		got, err := roleFromScope(scope)
		require.NoError(t, err, scope)
		assert.Equal(t, want, got, scope)
	}
	_, err := roleFromScope("openid " + ScopeRead)
	var oe *OAuthError
	require.ErrorAs(t, err, &oe)
	assert.Equal(t, ErrCodeInvalidScope, oe.Code)
}

func challengeFor(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestPKCE(t *testing.T) {
	v := strings.Repeat("a", 43)
	c := challengeFor(v)
	assert.True(t, validChallenge(c))
	assert.True(t, pkceMatches(c, v))
	assert.False(t, pkceMatches(c, strings.Repeat("b", 43)))
	assert.False(t, pkceMatches(c, "short"), "a verifier is 43 to 128 characters")
	assert.False(t, pkceMatches(challengeFor(strings.Repeat("a", 43)+"!"), strings.Repeat("a", 43)+"!"), "only unreserved characters")
	assert.False(t, validChallenge("plain-text-challenge"))
}

func TestMaxRole(t *testing.T) {
	assert.Equal(t, RoleAdmin, MaxRole(auth.RoleAdmin))
	assert.Equal(t, RoleWrite, MaxRole(auth.RoleAnalyst))
	assert.Equal(t, RoleRead, MaxRole(auth.RoleViewer))
	assert.Equal(t, RoleRead, MaxRole("nonsense"))
}

// A key, an agent token or the bypass admin never decides a consent, lists
// or revokes grants, or manages the client registry.
func TestOnlyAPersonDecides(t *testing.T) {
	svc, err := NewService(newFakeRepo(), "https://vg.example")
	require.NoError(t, err)
	u := auth.User{ID: "6f1c9e1a-1b2c-4d5e-8f90-123456789abc", Role: auth.RoleAdmin}
	viaKey := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), u), auth.APIKeyRecord{ID: "k"})
	for name, ctx := range map[string]context.Context{"no user": context.Background(), "via key": viaKey, "bypass admin": bypassCtx(t)} {
		_, err := svc.Approve(ctx, "6f1c9e1a-1b2c-4d5e-8f90-123456789abc", Approval{Role: RoleRead})
		assert.ErrorIs(t, err, ErrForbidden, name)
		_, err = svc.Deny(ctx, "6f1c9e1a-1b2c-4d5e-8f90-123456789abc")
		assert.ErrorIs(t, err, ErrForbidden, name)
		_, err = svc.GetRequest(ctx, "6f1c9e1a-1b2c-4d5e-8f90-123456789abc")
		assert.ErrorIs(t, err, ErrForbidden, name)
		_, err = svc.Revoke(ctx, "6f1c9e1a-1b2c-4d5e-8f90-123456789abc")
		assert.ErrorIs(t, err, ErrForbidden, name)
		_, err = svc.ListGrants(ctx, false)
		assert.ErrorIs(t, err, ErrForbidden, name)
		_, err = svc.ListClients(ctx)
		assert.ErrorIs(t, err, ErrForbidden, name)
		assert.ErrorIs(t, svc.DeleteClient(ctx, ClientIDPrefix+strings.Repeat("0", 32)), ErrForbidden, name)
	}
	_, err = svc.GetRequest(auth.ContextWithUser(context.Background(), u), "not-a-uuid")
	assert.ErrorIs(t, err, ErrNotFound, "a malformed id is not found, without a query")
}

func TestMetadata(t *testing.T) {
	svc, err := NewService(nil, "https://vg.example/")
	require.NoError(t, err)
	h := NewHandler(svc, nil, nil)
	get := func(f http.HandlerFunc) map[string]any {
		rec := httptest.NewRecorder()
		f(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var out map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	prm := get(h.ProtectedResource)
	assert.Equal(t, "https://vg.example/api/mcp", prm["resource"])
	assert.Equal(t, []any{"https://vg.example"}, prm["authorization_servers"])
	as := get(h.AuthorizationServer)
	assert.Equal(t, "https://vg.example", as["issuer"])
	assert.Equal(t, []any{"S256"}, as["code_challenge_methods_supported"], "MCP clients refuse an AS that does not advertise PKCE")
	assert.Equal(t, "https://vg.example/oauth/token", as["token_endpoint"])
	assert.Equal(t, "https://vg.example/oauth/register", as["registration_endpoint"])
	assert.Equal(t, "https://vg.example/.well-known/oauth-protected-resource/api/mcp", svc.ResourceMetadataURL())
}

func TestIsResource(t *testing.T) {
	svc, err := NewService(nil, "https://vg.example")
	require.NoError(t, err)
	for raw, ok := range map[string]bool{
		"": true, "https://vg.example/api/mcp": true, "https://VG.example/api/mcp/": true, "https://vg.example": true,
		"https://other.example/api/mcp": false, "https://vg.example/api/other": false, "not a url": false,
	} {
		assert.Equal(t, ok, svc.isResource(raw), raw)
	}
}

// The client's registered query survives the code being added, and no
// empty state is invented.
func TestWithQueryKeepsTheRegisteredQuery(t *testing.T) {
	assert.Equal(t, "https://good.example/cb?x=1;y=2&code=C", withQuery("https://good.example/cb?x=1;y=2", map[string][]string{"code": {"C"}}))
	assert.Equal(t, "http://127.0.0.1:5/cb?code=C", withQuery("http://127.0.0.1:5/cb", map[string][]string{"code": {"C"}}))
}
