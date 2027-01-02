package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

func TestGARTokenSource(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	calls := 0
	cons := fakeConnectors{all: []connector.Connector{
		{ID: "child1", Type: connector.TypeGCP, Config: map[string]string{connector.ChildKeyOrgConnectorID: "org", "auth_mode": "bad"}},
		{ID: "child2", Type: connector.TypeGCP, Config: map[string]string{connector.ChildKeyOrgConnectorID: "org", "auth_mode": "bad"}},
		{ID: "org", Type: connector.TypeGCPOrg, Config: map[string]string{"auth_mode": "bad"}},
		{ID: "good", Type: connector.TypeGCPOrg, Config: map[string]string{"auth_mode": "good"}},
	}}
	s := &garTokenSource{connectors: cons, source: func(_ context.Context, cfg map[string]string, scopes ...string) (oauth2.TokenSource, error) {
		calls++
		require.Equal(t, []string{garScope}, scopes)
		if cfg["auth_mode"] == "bad" {
			return nil, errors.New("denied")
		}
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "token", Expiry: expires}), nil
	}}
	tok, err := s.Token(t.Context(), "us-docker.pkg.dev")
	require.NoError(t, err)
	require.Equal(t, "token", tok.AccessToken)
	require.Equal(t, expires, tok.ExpiresAt)
	require.Equal(t, 2, calls, "the shared parent is tried only once")
}

func TestGARKeychainFallbackAndConfiguredFailure(t *testing.T) {
	reg, err := name.NewRegistry("us-docker.pkg.dev")
	require.NoError(t, err)
	keychain := &optionalGARKeychain{GARKeychain: &imagevuln.GARKeychain{Tokens: newGARTokenSource(nil)}}
	a, err := authn.Resolve(t.Context(), keychain, reg)
	require.NoError(t, err)
	require.Equal(t, authn.Anonymous, a)
	chain := authn.NewMultiKeychain(keychain, authn.NewKeychainFromHelper(testRegistryHelper{}))
	a, err = authn.Resolve(t.Context(), chain, reg)
	require.NoError(t, err)
	config, err := a.Authorization()
	require.NoError(t, err)
	require.Equal(t, "fallback", config.Username)
	keychain = &optionalGARKeychain{GARKeychain: &imagevuln.GARKeychain{Tokens: &garTokenSource{
		connectors: fakeConnectors{all: []connector.Connector{{ID: "bad", Type: connector.TypeGCP}}},
		source: func(context.Context, map[string]string, ...string) (oauth2.TokenSource, error) {
			return nil, errors.New("denied")
		},
	}}}
	_, err = authn.Resolve(t.Context(), keychain, reg)
	require.ErrorContains(t, err, "denied")
}

type testRegistryHelper struct{}

func (testRegistryHelper) Get(string) (string, string, error) { return "fallback", "token", nil }

func TestACRTenantConnector(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	s := &acrTokenSource{connectors: fakeConnectors{all: []connector.Connector{{ID: "tenant", Type: connector.TypeAzureTenant}}}, mint: func(context.Context, map[string]string, string) (string, time.Time, error) {
		return "token", expires, nil
	}}
	tok, err := s.Token(t.Context(), "registry.azurecr.io")
	require.NoError(t, err)
	require.Equal(t, "token", tok.RefreshToken)
}
