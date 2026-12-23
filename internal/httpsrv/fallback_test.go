package httpsrv

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

func newTestServer() *http.Server {
	return New(":0", Handlers{Auth: auth.NewHandler(nil), Explore: &explore.Handler{}})
}

func TestAPIFallback_UnknownPathIsProblem404(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestServer().Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

func TestAPIFallback_WrongMethodIsProblem405(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestServer().Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	require.Equal(t, "POST", rec.Header().Get("Allow"))
	var problem errs.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
	require.Equal(t, "/errors/method-not-allowed", problem.Type)
	require.Equal(t, "METHOD_NOT_ALLOWED", problem.ErrCode)
}

func TestAPIFallback_NonAPIPathStillServesSPA(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestServer().Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/findings", nil))
	require.NotEqual(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

// With no LLM provider there is no chat handler. The route must still exist and
// say why, not fall through to "no such endpoint".
func TestChat_WithoutProviderIs503NotUnknownEndpoint(t *testing.T) {
	srv := New(":0", Handlers{Auth: auth.NewHandlerBypass(), Explore: &explore.Handler{}})
	req := httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "no LLM provider configured")
}

// With MCP OAuth off, an OAuth client's probes must read as absent: a 200
// index.html would be parsed as metadata or a registration answer.
func TestFallback_UnmountedOAuthIsProblem404(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/.well-known/oauth-authorization-server"},
		{http.MethodGet, "/.well-known/oauth-protected-resource"},
		{http.MethodGet, "/.well-known/anything-else"},
		{http.MethodPost, "/oauth/register"},
		{http.MethodPost, "/oauth/token"},
		{http.MethodDelete, "/findings"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			newTestServer().Handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
		})
	}
}

// A non-GET request to a path that exists under another method is a 405, as
// on /api/.
func TestFallback_NonAPIWrongMethodIsProblem405(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestServer().Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/readyz", nil))
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code, rec.Body.String())
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

// The status route answers whether or not OAuth is mounted.
func TestOAuthStatus_ReportsWhetherMounted(t *testing.T) {
	srv := New(":0", Handlers{Auth: auth.NewHandlerBypass(), Explore: &explore.Handler{}})
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/oauth/status", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"enabled":false}`, rec.Body.String())
}
