//go:build integration

package httpsrv

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// agentIssuer is the in-process OIDC issuer buildServer's agent federation
// trusts; each buildServer replaces it.
var agentIssuer *testAgentIssuer

type testAgentIssuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newAgentIssuer(t *testing.T) *testAgentIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	is := &testAgentIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": is.srv.URL, "jwks_uri": is.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes())}}})
	})
	is.srv = httptest.NewTLSServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

func (is *testAgentIssuer) token(t *testing.T, sub, aud string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": is.srv.URL, "sub": sub, "aud": aud, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(is.key)
	require.NoError(t, err)
	return s
}

// The real server: an admin registers an identity, a workload exchanges its
// token, and the access token is a key-equivalent credential with the
// identity's scope. Responses are checked against the OpenAPI document.
func TestAgentFederation_RealServer(t *testing.T) {
	srv, login := buildServer(t)
	admin, viewer := login("admin"), login("viewer")

	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	doc, err := loader.LoadFromFile(specPath)
	require.NoError(t, err)
	doc.Servers = nil
	router, err := gorillamux.NewRouter(doc)
	require.NoError(t, err)
	conforms := func(method, path string, rec *httptest.ResponseRecorder) {
		var r routers.Router = router
		conformsToSpec(t, r, method, path, rec)
	}

	register := func(subject, scope string) string {
		body := `{"name":"it-` + subject + `","issuer":"` + agentIssuer.srv.URL + `","audience":"vulngraph","subject":"` + subject + `","scope":"` + scope + `"}`
		rec := do(srv, http.MethodPost, "/api/agent-identities", admin, body)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		conforms(http.MethodPost, "/api/agent-identities", rec)
		var out struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out.ID
	}
	exchange := func(subject, aud string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"subject_token": agentIssuer.token(t, subject, aud)})
		return do(srv, http.MethodPost, "/api/auth/agent-token", nil, string(body))
	}
	accessToken := func(subject string) string {
		rec := exchange(subject, "vulngraph")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conforms(http.MethodPost, "/api/auth/agent-token", rec)
		var out struct {
			AccessToken string `json:"access_token"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.True(t, strings.HasPrefix(out.AccessToken, "gpa_"))
		return out.AccessToken
	}

	readID := register("agent-read", "read")
	register("agent-admin", "admin")
	list := do(srv, http.MethodGet, "/api/agent-identities", admin, "")
	require.Equal(t, http.StatusOK, list.Code)
	conforms(http.MethodGet, "/api/agent-identities", list)

	t.Run("admin routes refuse a viewer and the unauthenticated", func(t *testing.T) {
		require.Equal(t, http.StatusForbidden, do(srv, http.MethodGet, "/api/agent-identities", viewer, "").Code)
		require.Equal(t, http.StatusForbidden, do(srv, http.MethodPost, "/api/agent-identities", viewer, `{}`).Code)
		require.Equal(t, http.StatusUnauthorized, do(srv, http.MethodGet, "/api/agent-identities", nil, "").Code)
		require.Equal(t, http.StatusUnauthorized, do(srv, http.MethodPost, "/api/agent-identities", nil, `{}`).Code)
	})

	t.Run("a refused exchange is one generic 401", func(t *testing.T) {
		for _, rec := range []*httptest.ResponseRecorder{exchange("nobody", "vulngraph"), exchange("agent-read", "elsewhere")} {
			require.Equal(t, http.StatusUnauthorized, rec.Code)
			conforms(http.MethodPost, "/api/auth/agent-token", rec)
			require.Contains(t, rec.Body.String(), "token exchange refused")
		}
	})

	t.Run("a read-scoped token reads and nothing more", func(t *testing.T) {
		tok := accessToken("agent-read")
		require.Equal(t, http.StatusOK, doKey(srv, http.MethodGet, "/api/connectors", tok, "").Code)
		require.Equal(t, http.StatusForbidden, doKey(srv, http.MethodPost, "/api/connectors", tok, `{}`).Code)
		require.Equal(t, http.StatusForbidden, doKey(srv, http.MethodGet, "/api/agent-identities", tok, "").Code)
	})

	t.Run("an admin-scoped token still cannot manage credentials, users or identities", func(t *testing.T) {
		tok := accessToken("agent-admin")
		require.Equal(t, http.StatusOK, doKey(srv, http.MethodGet, "/api/agent-identities", tok, "").Code, "listing is an admin read")
		for _, c := range []struct{ method, path string }{
			{http.MethodPost, "/api/agent-identities"},
			{http.MethodPatch, "/api/agent-identities/" + readID},
			{http.MethodDelete, "/api/agent-identities/" + readID},
			{http.MethodPost, "/api/keys"},
			{http.MethodPost, "/api/users"},
			{http.MethodPost, "/api/connectors"},
			{http.MethodPost, "/api/decisions/d-1/execution/run"},
			{http.MethodPost, "/api/decisions/d-1/execution/mark-failed"},
		} {
			require.Equal(t, http.StatusForbidden, doKey(srv, c.method, c.path, tok, `{"enabled":false}`).Code, c.method+" "+c.path)
		}
	})

	t.Run("disabling the identity ends its token at once", func(t *testing.T) {
		tok := accessToken("agent-read")
		require.Equal(t, http.StatusOK, doKey(srv, http.MethodGet, "/api/connectors", tok, "").Code)
		rec := do(srv, http.MethodPatch, "/api/agent-identities/"+readID, admin, `{"enabled":false}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conforms(http.MethodPatch, "/api/agent-identities/"+readID, rec)
		require.Equal(t, http.StatusUnauthorized, doKey(srv, http.MethodGet, "/api/connectors", tok, "").Code)
		require.Equal(t, http.StatusUnauthorized, exchange("agent-read", "vulngraph").Code)

		require.Equal(t, http.StatusOK, do(srv, http.MethodPatch, "/api/agent-identities/"+readID, admin, `{"enabled":true}`).Code)
		require.Equal(t, http.StatusUnauthorized, doKey(srv, http.MethodGet, "/api/connectors", tok, "").Code, "re-enabling does not revive it")
	})

	t.Run("delete", func(t *testing.T) {
		rec := do(srv, http.MethodDelete, "/api/agent-identities/"+readID, admin, "")
		require.Equal(t, http.StatusNoContent, rec.Code)
		conforms(http.MethodDelete, "/api/agent-identities/"+readID, rec)
		require.Equal(t, http.StatusUnauthorized, exchange("agent-read", "vulngraph").Code)
	})
}
