package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakeGitHubConnectors struct {
	collecting []string
	byID       map[string]connector.Connector
	err        error
}

func (f fakeGitHubConnectors) ConnectorsCollecting(context.Context, string) ([]string, error) {
	return f.collecting, f.err
}

func (f fakeGitHubConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	c, ok := f.byID[id]
	if !ok {
		return connector.Connector{}, errors.New("not found")
	}
	return c, nil
}

func ghConn(id, base string, enabled bool) connector.Connector {
	return connector.Connector{ID: id, Type: connector.TypeGitHub, Enabled: enabled, Config: map[string]string{"base_url": base}}
}

func TestGitHubAppConfig_OneEnabledConnectorOnly(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		f       fakeGitHubConnectors
		wantURL string
		wantErr string
	}{
		"one collector": {
			f:       fakeGitHubConnectors{collecting: []string{"a"}, byID: map[string]connector.Connector{"a": ghConn("a", "https://ghe.example.com/api/v3", true)}},
			wantURL: "https://ghe.example.com/api/v3",
		},
		"a disabled second collector is not a rival": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", false)}},
		},
		"another connector type is not a rival": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": {ID: "b", Type: connector.TypeAWS, Enabled: true}}},
		},
		"github.com and an enterprise server both collect the repo": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", true)}},
			wantErr: "more than one GitHub connector",
		},
		"none collects it": {f: fakeGitHubConnectors{}, wantErr: "no enabled GitHub connector"},
		"the lookup fails": {f: fakeGitHubConnectors{err: errors.New("db down")}, wantErr: "db down"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := githubAppConfig(tc.f)(ctx, "acme-corp/infra")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, cfg)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantURL, cfg["base_url"])
		})
	}
}

func TestRepoHosts_AmbiguityIsTheSentinelThePlanAbstainsOn(t *testing.T) {
	two := fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
		"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", true)}}
	require.ErrorIs(t, repoHosts{svc: two}.SoleConnector(context.Background(), "acme-corp/infra"), codefix.ErrAmbiguousRepo)

	one := fakeGitHubConnectors{collecting: []string{"a"}, byID: map[string]connector.Connector{"a": ghConn("a", "", true)}}
	require.NoError(t, repoHosts{svc: one}.SoleConnector(context.Background(), "acme-corp/infra"))
	err := repoHosts{svc: fakeGitHubConnectors{}}.SoleConnector(context.Background(), "acme-corp/infra")
	require.Error(t, err)
	require.NotErrorIs(t, err, codefix.ErrAmbiguousRepo)
}
