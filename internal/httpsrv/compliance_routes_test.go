package httpsrv

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/compliance"
)

// An intended exception is a person's decision: on the real mux, no API key
// may make or revoke one, an admin's included, and a viewer's key is no admin.
// (A signed-in viewer's 403 is driven in TestOpenAPIContract.)
func TestComplianceExceptionRoutes_RefuseAPIKeys(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	key := func(id string, role auth.Role) auth.APIKeyRecord {
		return auth.APIKeyRecord{ID: id, UserID: "u-" + id, OwnerEmail: id + "@x.example", OwnerRole: role, ExpiresAt: exp}
	}
	authH := auth.NewHandler(nil).WithAPIKeys(tokenTable{
		"gph_admin": key("admin", auth.RoleAdmin), "gph_viewer": key("viewer", auth.RoleViewer),
	})
	mux := newMux(Handlers{Auth: authH, Compliance: compliance.NewHandler(&compliance.Service{})})
	body := `{"control_id":"CIS-AWS-5.3","check_id":"aws-alb-internet-facing","resource_id":"lb-1","reason":"ingress","expires_at":"` +
		exp.Add(24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	call := func(method, path, token string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/compliance/exceptions"},
		{http.MethodDelete, "/api/compliance/exceptions?control_id=CIS-AWS-5.3&check_id=aws-alb-internet-facing&resource_id=lb-1"},
	} {
		for _, token := range []string{"gph_admin", "gph_viewer"} {
			require.Equal(t, http.StatusForbidden, call(route.method, route.path, token), route.method+" with "+token)
		}
		require.Equal(t, http.StatusUnauthorized, call(route.method, route.path, ""), route.method)
	}
}
