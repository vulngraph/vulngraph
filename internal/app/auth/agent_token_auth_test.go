package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func agentTokenHandler() *Handler {
	exp := time.Now().Add(time.Hour)
	return NewHandler(NewService(newFakeRepo())).
		WithAPIKeys(fakeKeys{
			"gph_key": {ID: "k1", UserID: "u1", Scope: "admin", OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp},
		}).
		WithAgentTokens(fakeKeys{
			"gpa_admin": {ID: "t1", UserID: "u1", Name: "ci", Scope: "admin", AgentIdentityID: "ident-1",
				OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp},
			"gpa_read": {ID: "t2", UserID: "u1", Name: "ci", Scope: "read", AgentIdentityID: "ident-2",
				OwnerEmail: "a@corp.example", OwnerRole: RoleAdmin, ExpiresAt: exp},
			"gpa_demoted": {ID: "t3", UserID: "u2", Name: "ci", Scope: "admin", AgentIdentityID: "ident-3",
				OwnerEmail: "b@corp.example", OwnerRole: RoleViewer, ExpiresAt: exp},
			"gph_wrong_kind": {ID: "t4", UserID: "u1", Scope: "admin", OwnerRole: RoleAdmin, ExpiresAt: exp},
		})
}

func serveWith(h http.HandlerFunc, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/x", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func TestRequireAuth_AgentTokenActsAsAnAPIKey(t *testing.T) {
	h := agentTokenHandler()
	run := func(token string) (int, User, APIKeyRecord, bool) {
		var u User
		var k APIKeyRecord
		var viaKey bool
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			u, _ = UserFromContext(r.Context())
			k, viaKey = APIKeyFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		})(w, req)
		return w.Code, u, k, viaKey
	}

	code, u, k, viaKey := run("gpa_admin")
	require.Equal(t, http.StatusOK, code)
	require.True(t, viaKey, "every API-key rule keys on APIKeyFromContext, so a federated token must set it")
	require.Equal(t, "u1", u.ID)
	require.Equal(t, "a@corp.example", u.Email, "the principal is the owner")
	require.Equal(t, RoleAdmin, u.Role)
	require.Equal(t, "t1", k.ID)
	require.Equal(t, "ident-1", k.AgentIdentityID)

	_, u, _, _ = run("gpa_read")
	require.Equal(t, RoleViewer, u.Role, "the identity's scope applies")

	_, u, _, _ = run("gpa_demoted")
	require.Equal(t, RoleViewer, u.Role, "a token never exceeds its owner's current role")

	code, _, _, _ = run("gpa_unknown")
	require.Equal(t, http.StatusUnauthorized, code)

	code, _, _, _ = run("gph_wrong_kind")
	require.Equal(t, http.StatusUnauthorized, code, "a gph_ token is checked by the API key verifier only")

	code, _, _, _ = run("gph_key")
	require.Equal(t, http.StatusOK, code, "API keys keep working with federation on")
}

func TestRequireAuth_AgentTokenRefusedWhenFederationIsOff(t *testing.T) {
	h := NewHandler(NewService(newFakeRepo())).WithAPIKeys(fakeKeys{
		"gpa_admin": {ID: "k1", UserID: "u1", Scope: "admin", OwnerRole: RoleAdmin, ExpiresAt: time.Now().Add(time.Hour)},
		"gph_key":   {ID: "k2", UserID: "u1", Scope: "admin", OwnerRole: RoleAdmin, ExpiresAt: time.Now().Add(time.Hour)},
	})
	for token, want := range map[string]int{"gpa_admin": http.StatusUnauthorized, "gph_key": http.StatusOK} {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.RequireAuth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })(w, req)
		require.Equal(t, want, w.Code, token)
	}
}

func TestRequireSession_RefusesAgentToken(t *testing.T) {
	h := agentTokenHandler()
	reached := false
	guarded := h.RequireAuth(h.RequireSession(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	for _, token := range []string{"gpa_admin", "gph_key"} {
		reached = false
		w := serveWith(guarded, token)
		require.Equal(t, http.StatusForbidden, w.Code, token)
		require.False(t, reached, token)
	}
}

func TestRequireRole_AgentTokenIsCappedByScope(t *testing.T) {
	h := agentTokenHandler()
	adminOnly := h.RequireAuth(RequireRole(RoleAdmin, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	w := serveWith(adminOnly, "gpa_admin")
	require.Equal(t, http.StatusOK, w.Code)
	w = serveWith(adminOnly, "gpa_read")
	require.Equal(t, http.StatusForbidden, w.Code, "a read-scoped identity cannot reach an admin route even for an admin owner")
	w = serveWith(adminOnly, "gpa_demoted")
	require.Equal(t, http.StatusForbidden, w.Code, "a demoted owner takes the identity down with them")
}

func TestUserAdminHandlers_AgentToken_403(t *testing.T) {
	h := agentTokenHandler()
	for name, fn := range map[string]http.HandlerFunc{"create user": h.CreateUser, "update user": h.UpdateUser, "delete user": h.DeleteUser} {
		w := serveWith(h.RequireAuth(fn), "gpa_admin")
		require.Equal(t, http.StatusForbidden, w.Code, name)
	}
}
