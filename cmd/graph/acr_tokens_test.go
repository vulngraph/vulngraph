package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakeConnectors struct{ all []connector.Connector }

func (f fakeConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return f.all, nil
}

func (f fakeConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	for _, c := range f.all {
		if c.ID == id {
			return c, nil
		}
	}
	return connector.Connector{}, errors.New("not found")
}

func TestACRTokenSource(t *testing.T) {
	cons := fakeConnectors{all: []connector.Connector{
		{ID: "aws", Type: connector.TypeAWS},
		{ID: "bad", Type: connector.TypeAzure, Config: map[string]string{"tenant_id": "bad"}},
		{ID: "good", Type: connector.TypeAzure, Config: map[string]string{"tenant_id": "good"}},
	}}
	exp := time.Now().Add(time.Hour)
	s := &acrTokenSource{connectors: cons, mint: func(_ context.Context, cfg map[string]string, host string) (string, time.Time, error) {
		if cfg["tenant_id"] == "bad" {
			return "", time.Time{}, errors.New("denied")
		}
		return "tok-" + host, exp, nil
	}}
	tok, err := s.Token(t.Context(), "a.azurecr.io")
	require.NoError(t, err)
	assert.Equal(t, "tok-a.azurecr.io", tok.RefreshToken)
	assert.Equal(t, exp, tok.ExpiresAt)

	none := &acrTokenSource{connectors: fakeConnectors{all: []connector.Connector{{ID: "aws", Type: connector.TypeAWS}}}, mint: s.mint}
	_, err = none.Token(t.Context(), "a.azurecr.io")
	require.ErrorContains(t, err, "no enabled Azure connector")

	allBad := &acrTokenSource{connectors: fakeConnectors{all: cons.all[1:2]}, mint: s.mint}
	_, err = allBad.Token(t.Context(), "a.azurecr.io")
	require.ErrorContains(t, err, "denied")
}
