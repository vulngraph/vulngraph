package explore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// A request limited to some accounts sends them to the worker on every RPC
// it makes; one that is not sends no scope header.
func TestEngineRPCRepoSendsTheScope(t *testing.T) {
	var headers []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Clone())
		if v := r.Header.Get(EngineRPCScopeHeader); v != "" {
			w.Header().Set(EngineRPCScopeAppliedHeader, v)
		}
		_, _ = w.Write([]byte(`{"nodes":[],"edges":[]}`))
	}))
	defer srv.Close()
	rpc := NewEngineRPCRepo(srv.URL, "")

	_, err := rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.NoError(t, err)
	s, _ := estatescope.New([]string{"222", "111"})
	ctx := estatescope.With(context.Background(), s)
	_, err = rpc.RunCypher(ctx, "MATCH (n) RETURN n", 10, 10)
	require.NoError(t, err)
	_, err = rpc.MatchSeed(ctx, NodeMatch{IDs: []string{"x"}}, 5)
	require.NoError(t, err)

	require.Len(t, headers, 3)
	assert.Empty(t, headers[0].Values(EngineRPCScopeHeader))
	assert.Equal(t, `["111","222"]`, headers[1].Get(EngineRPCScopeHeader))
	assert.Equal(t, `["111","222"]`, headers[2].Get(EngineRPCScopeHeader))
}

// A worker that answers a scoped request without echoing the accounts it
// applied (an older worker, a proxy that dropped the header) is refused, not
// trusted to have limited the read.
func TestEngineRPCRepoRefusesAnUnconfirmedScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"nodes":[],"edges":[]}`))
	}))
	defer srv.Close()
	rpc := NewEngineRPCRepo(srv.URL, "")
	s, _ := estatescope.New([]string{"111"})
	_, err := rpc.RunCypher(estatescope.With(context.Background(), s), "MATCH (n) RETURN n", 10, 10)
	require.ErrorIs(t, err, ErrScopeNotApplied)
	_, err = rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.NoError(t, err, "an unscoped request needs no echo")
}
