package agentidentity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func newHandler(f *fixture, perMinute float64) *Handler {
	return NewHandler(f.svc, func(*http.Request) string { return "203.0.113.7" }, auth.NewKeyedLimiter(perMinute, int(perMinute)))
}

func do(h http.HandlerFunc, method, path, body string, user *auth.User) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if !strings.HasSuffix(path, "/agent-identities") && !strings.HasSuffix(path, "/agent-token") {
		req.SetPathValue("id", path[strings.LastIndex(path, "/")+1:])
	}
	if user != nil {
		req = req.WithContext(auth.ContextWithUser(req.Context(), *user))
	}
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func detail(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var p struct {
		Detail string `json:"detail"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &p))
	return p.Detail
}

var admin = &auth.User{ID: "owner-1", Email: "a@corp.example", Role: auth.RoleAdmin}

func TestExchange_EveryRefusalIsTheSame401(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	h := newHandler(f, 1000)
	body := func(tok string) string {
		b, _ := json.Marshal(map[string]string{"subject_token": tok})
		return string(b)
	}

	unknownIssuer := do(h.Exchange, "POST", "/api/auth/agent-token", body(unsignedJWT("https://x.example", testSubject, testAudience)), nil)
	notJWT := do(h.Exchange, "POST", "/api/auth/agent-token", body("nonsense"), nil)
	f.verifier.err = errBadSignature
	badSig := do(h.Exchange, "POST", "/api/auth/agent-token", body(unsignedJWT(testIssuer, testSubject, testAudience)), nil)

	for _, w := range []*httptest.ResponseRecorder{unknownIssuer, notJWT, badSig} {
		require.Equal(t, http.StatusUnauthorized, w.Code)
		require.Equal(t, exchangeRefusedDetail, detail(t, w))
		require.NotContains(t, w.Body.String(), "signature")
		require.NotContains(t, w.Body.String(), testIssuer)
	}
}

func TestExchange_FederationOffIs404(t *testing.T) {
	f := newFixture(t)
	f.svc.WithFederation(false)
	w := do(newHandler(f, 10).Exchange, "POST", "/api/auth/agent-token", `{"subject_token":"a.b.c"}`, nil)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestExchange_BadRequestsAndRateLimit(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	h := newHandler(f, 5)
	for _, body := range []string{`not json`, `{}`, `{"subject_token":"x","extra":1}`, `{"subject_token":"x","requested_ttl_seconds":-5}`} {
		w := do(h.Exchange, "POST", "/api/auth/agent-token", body, nil)
		require.Equal(t, http.StatusBadRequest, w.Code, body)
	}
	require.Equal(t, http.StatusUnauthorized, do(h.Exchange, "POST", "/api/auth/agent-token", `{"subject_token":"x"}`, nil).Code)
	w := do(h.Exchange, "POST", "/api/auth/agent-token", `{"subject_token":"x"}`, nil)
	require.Equal(t, http.StatusTooManyRequests, w.Code, "the sixth request from one address is over the budget of 5")
	require.NotEmpty(t, w.Header().Get("Retry-After"))
}

func TestExchange_Success(t *testing.T) {
	f := newFixture(t)
	f.register(t, nil)
	h := newHandler(f, 10)
	w := do(h.Exchange, "POST", "/api/auth/agent-token",
		`{"subject_token":"`+unsignedJWT(testIssuer, testSubject, testAudience)+`","requested_ttl_seconds":300}`, nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, "Bearer", got["token_type"])
	require.EqualValues(t, 300, got["expires_in"])
	require.True(t, strings.HasPrefix(got["access_token"].(string), "gpa_"))
}

func TestAdminHandlers(t *testing.T) {
	f := newFixture(t)
	h := newHandler(f, 10)
	create := `{"name":"triage","issuer":"` + testIssuer + `","audience":"vulngraph","subject":"s1","scope":"write"}`

	w := do(h.Create, "POST", "/api/agent-identities", create, admin)
	require.Equal(t, http.StatusCreated, w.Code)
	var created map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, "owner-1", created["owner_user_id"])
	require.EqualValues(t, 900, created["max_ttl_seconds"])
	id := created["id"].(string)

	require.Equal(t, http.StatusConflict, do(h.Create, "POST", "/api/agent-identities", create, admin).Code)
	require.Equal(t, http.StatusBadRequest, do(h.Create, "POST", "/api/agent-identities", strings.Replace(create, testIssuer, "http://x.example", 1), admin).Code)
	require.Equal(t, http.StatusBadRequest, do(h.Create, "POST", "/api/agent-identities", strings.Replace(create, "write", "inventory", 1), admin).Code)
	require.Equal(t, http.StatusBadRequest, do(h.Create, "POST", "/api/agent-identities", strings.Replace(create, `"s1"`, `"*"`, 1), admin).Code)

	analyst := &auth.User{ID: "u2", Role: auth.RoleAnalyst}
	require.Equal(t, http.StatusForbidden, do(h.Create, "POST", "/api/agent-identities", strings.Replace(create, "write", "admin", 1), analyst).Code,
		"a scope above the creator's role is refused")

	list := do(h.List, "GET", "/api/agent-identities", "", admin)
	require.Equal(t, http.StatusOK, list.Code)
	require.Contains(t, list.Body.String(), id)

	// Only enabled can be patched; issuer, audience and subject are fixed.
	for _, body := range []string{`{"issuer":"https://evil.example"}`, `{"subject":"x","enabled":true}`, `{}`} {
		require.Equal(t, http.StatusBadRequest, do(h.SetEnabled, "PATCH", "/api/agent-identities/"+id, body, admin).Code, body)
	}
	require.Equal(t, http.StatusOK, do(h.SetEnabled, "PATCH", "/api/agent-identities/"+id, `{"enabled":false}`, admin).Code)
	require.False(t, f.repo.identities[0].Enabled)
	require.Equal(t, http.StatusNotFound, do(h.SetEnabled, "PATCH", "/api/agent-identities/not-a-uuid", `{"enabled":true}`, admin).Code)

	require.Equal(t, http.StatusNoContent, do(h.Delete, "DELETE", "/api/agent-identities/"+id, "", admin).Code)
	require.Equal(t, http.StatusNotFound, do(h.Delete, "DELETE", "/api/agent-identities/"+id, "", admin).Code)
}

func TestCreate_FederationOffExplainsWhy(t *testing.T) {
	f := newFixture(t)
	f.svc.WithFederation(false)
	w := do(newHandler(f, 1).Create, "POST", "/api/agent-identities",
		`{"name":"n","issuer":"`+testIssuer+`","audience":"a","subject":"s"}`, admin)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, detail(t, w), "AGENT_FEDERATION_ENABLED")
}

// The router wraps the admin routes in RequireRole(admin) and RequireSession
// (server.go); this is the same wrapping over a non-admin and over a federated
// token.
func TestAdminRoutes_NonAdminAndAgentToken_403(t *testing.T) {
	f := newFixture(t)
	h := newHandler(f, 10)
	authH := auth.NewHandler(nil)
	routes := map[string]http.HandlerFunc{"create": h.Create, "patch": h.SetEnabled, "delete": h.Delete, "list": h.List}
	for name, fn := range routes {
		gated := authH.RequireSession(auth.RequireRole(auth.RoleAdmin, fn))
		for _, role := range []auth.Role{auth.RoleViewer, auth.RoleAnalyst} {
			require.Equal(t, http.StatusForbidden, do(gated, "POST", "/api/agent-identities", `{}`, &auth.User{ID: "u", Role: role}).Code, name+" "+string(role))
		}
		req := httptest.NewRequest("POST", "/api/agent-identities", strings.NewReader(`{}`))
		ctx := auth.ContextWithUser(req.Context(), *admin)
		ctx = auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "t1", AgentIdentityID: "ident-1", Scope: "admin"})
		w := httptest.NewRecorder()
		gated(w, req.WithContext(ctx))
		if name != "list" {
			require.Equal(t, http.StatusForbidden, w.Code, name+": an admin-scoped federated token cannot manage identities")
		}
	}
	require.Empty(t, f.repo.identities)
}

// issuer is an in-process OIDC provider over TLS.
type issuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	is := &issuer{key: key}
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

func (is *issuer) token(t *testing.T, sub, aud string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": is.srv.URL, "sub": sub, "aud": aud, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(is.key)
	require.NoError(t, err)
	return s
}

// tokenAdapter is the cmd/graph adapter: a gpa_ token authenticates as an API
// key owned by the identity's owner.
type tokenAdapter struct{ svc *Service }

func (a tokenAdapter) Verify(ctx context.Context, plaintext string) (auth.APIKeyRecord, error) {
	tok, err := a.svc.Verify(ctx, plaintext)
	if err != nil {
		return auth.APIKeyRecord{}, err
	}
	return auth.APIKeyRecord{
		ID: tok.TokenID, UserID: tok.Identity.OwnerUserID, Name: tok.Identity.Name, Scope: string(tok.Identity.Scope),
		OwnerEmail: tok.OwnerEmail, OwnerRole: auth.Role(tok.OwnerRole), ExpiresAt: tok.ExpiresAt, AgentIdentityID: tok.Identity.ID,
	}, nil
}

// The whole path with the real verifier: exchange a signed token over HTTP,
// use the access token on a route, then take the identity away.
func TestEndToEnd_ExchangeUseAndRevoke(t *testing.T) {
	is := newIssuer(t)
	f := newFixture(t)
	f.svc = NewService(f.repo, adapter{auth.NewWorkloadVerifierWithClient(is.srv.Client())}).WithFederation(true).WithAudit(f.audit)
	id, err := f.svc.Create(context.Background(), NewIdentity{
		Name: "triage", Issuer: is.srv.URL, Audience: testAudience, Subject: "agent-1", Scope: ScopeRead, OwnerUserID: "owner-1"})
	require.NoError(t, err)
	h := newHandler(f, 100)
	authH := auth.NewHandler(nil).WithAgentTokens(tokenAdapter{f.svc})
	whoami := authH.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]string{"email": u.Email, "role": string(u.Role)})
	})
	exchange := func(token string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"subject_token": token})
		return do(h.Exchange, "POST", "/api/auth/agent-token", string(b), nil)
	}
	use := func(access string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		w := httptest.NewRecorder()
		whoami(w, req)
		return w
	}

	require.Equal(t, http.StatusUnauthorized, exchange(is.token(t, "someone-else", testAudience)).Code)
	require.Equal(t, http.StatusUnauthorized, exchange(is.token(t, "agent-1", "wrong-audience")).Code)

	w := exchange(is.token(t, "agent-1", testAudience))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))

	me := use(got.AccessToken)
	require.Equal(t, http.StatusOK, me.Code)
	require.Contains(t, me.Body.String(), `"role":"viewer"`, "a read-scoped identity is a viewer even for an admin owner")

	_, err = f.svc.SetEnabled(context.Background(), id.ID, false)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, use(got.AccessToken).Code, "disabling ends outstanding tokens at once")
	require.Equal(t, http.StatusUnauthorized, exchange(is.token(t, "agent-1", testAudience)).Code)
}

type verifierFunc interface {
	Verify(ctx context.Context, issuer, audience, raw string) (auth.WorkloadClaims, error)
}

func (a adapter) Verify(ctx context.Context, issuer, audience, raw string) (Claims, error) {
	c, err := a.v.Verify(ctx, issuer, audience, raw)
	return Claims{Issuer: c.Issuer, Subject: c.Subject}, err
}

type adapter struct{ v verifierFunc }
