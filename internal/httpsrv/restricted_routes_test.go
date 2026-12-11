package httpsrv

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/iacplan"
	"github.com/vulngraph/vulngraph/internal/app/mcp"
	"github.com/vulngraph/vulngraph/internal/app/pkginv"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// Every route a restricted key scope may reach must be a pattern the server
// really registers: a renamed route would otherwise leave a customer's
// forwarder or agent answered 403 by RequireAuth's allowlist, with no test red.
func TestRestrictedScopeRoutesAreRegistered(t *testing.T) {
	mux := newMux(Handlers{
		Auth:          auth.NewHandler(nil),
		Explore:       &explore.Handler{},
		MCP:           mcp.NewHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil),
		PkgInv:        pkginv.NewHandler(nil),
		RuntimeEvents: runtimeevent.NewHandler(nil, nil),
		IaCPlan:       iacplan.NewHandler(nil),
	})
	served := func(pattern string) string {
		method, path, _ := strings.Cut(pattern, " ")
		req := httptest.NewRequest(method, pathParam.ReplaceAllString(path, "x"), nil)
		_, got := mux.Handler(req)
		return got
	}

	require.NotEqual(t, "POST /api/runtime-events-renamed/{cluster}", served("POST /api/runtime-events-renamed/{cluster}"),
		"the probe tells a registered route from an unregistered one")
	scopes := auth.RestrictedScopeRoutes()
	require.Contains(t, scopes, auth.ScopeRuntimeEvents)
	require.Contains(t, scopes, auth.ScopeInventory)
	require.Contains(t, scopes, auth.ScopeIaC)
	for scope, patterns := range scopes {
		require.NotEmpty(t, patterns, scope)
		for _, pattern := range patterns {
			require.Equal(t, pattern, served(pattern), "scope %s: its allowlisted route is registered under this pattern", scope)
		}
	}
}
