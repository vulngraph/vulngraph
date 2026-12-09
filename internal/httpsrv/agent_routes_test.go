package httpsrv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentidentity"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type tokenTable map[string]auth.APIKeyRecord

func (t tokenTable) Verify(_ context.Context, plaintext string) (auth.APIKeyRecord, error) {
	if r, ok := t[plaintext]; ok {
		return r, nil
	}
	return auth.APIKeyRecord{}, errors.New("unknown")
}

// emptyList answers the one repository call the list route makes.
type emptyList struct{ agentidentity.Repository }

func (emptyList) List(context.Context) ([]agentidentity.Identity, error) { return nil, nil }

// The agent-identity routes as the real mux registers them: an admin key or an
// admin-scoped agent token may list, nothing a key or token holds may change an
// identity, and a read-scoped token is not an admin.
func TestAgentIdentityRoutes_AuthorizationOnTheRealMux(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	owner := auth.APIKeyRecord{UserID: "u1", OwnerEmail: "a@x.example", OwnerRole: auth.RoleAdmin, ExpiresAt: exp}
	withScope := func(scope, agentID string) auth.APIKeyRecord {
		r := owner
		r.ID, r.Scope, r.AgentIdentityID = "t-"+scope, scope, agentID
		return r
	}
	authH := auth.NewHandler(nil).
		WithAPIKeys(tokenTable{"gph_admin": withScope("admin", "")}).
		WithAgentTokens(tokenTable{"gpa_admin": withScope("admin", "ident-1"), "gpa_read": withScope("read", "ident-2")})
	svc := agentidentity.NewService(emptyList{}, nil).WithFederation(true)
	mux := newMux(Handlers{
		Auth:          authH,
		AgentIdentity: agentidentity.NewHandler(svc, authH.ClientAddr, auth.NewKeyedLimiter(100, 100)),
	})
	id := "00000000-0000-0000-0000-000000000001"
	call := func(method, path, token string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"enabled":false}`))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	for _, token := range []string{"gph_admin", "gpa_admin"} {
		require.Equal(t, http.StatusOK, call(http.MethodGet, "/api/agent-identities", token), token+" lists")
	}
	require.Equal(t, http.StatusForbidden, call(http.MethodGet, "/api/agent-identities", "gpa_read"), "a read-scoped token is not an admin")
	require.Equal(t, http.StatusUnauthorized, call(http.MethodGet, "/api/agent-identities", ""))
	require.Equal(t, http.StatusUnauthorized, call(http.MethodGet, "/api/agent-identities", "gpa_unknown"))

	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/agent-identities"},
		{http.MethodPatch, "/api/agent-identities/" + id},
		{http.MethodDelete, "/api/agent-identities/" + id},
	} {
		for _, token := range []string{"gph_admin", "gpa_admin", "gpa_read"} {
			require.Equal(t, http.StatusForbidden, call(route.method, route.path, token), route.method+" "+route.path+" with "+token)
		}
		require.Equal(t, http.StatusUnauthorized, call(route.method, route.path, ""), route.method+" "+route.path)
	}
}
