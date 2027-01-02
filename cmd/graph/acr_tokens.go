package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	azurecollect "github.com/vulngraph/vulngraph/internal/collect/azure"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

// acrTokenSource mints Azure Container Registry pull credentials with an
// enabled Azure connector's credentials. A registry host does not name its
// subscription, so each Azure connector is tried in order and the first
// exchange that succeeds is used; whether that identity may pull the image is
// the registry's answer, and shows up as the pull's own error.
type acrTokenSource struct {
	connectors connectorLister
	// mint is azurecollect.ACRRefreshToken; a field so tests never call Azure.
	mint func(ctx context.Context, cfg map[string]string, loginServer string) (string, time.Time, error)
}

func newACRTokenSource(connectors connectorLister) *acrTokenSource {
	return &acrTokenSource{connectors: connectors, mint: azurecollect.ACRRefreshToken}
}

// Token implements imagevuln.ACRTokenSource.
func (s *acrTokenSource) Token(ctx context.Context, loginServer string) (imagevuln.ACRToken, error) {
	if s.connectors == nil {
		return imagevuln.ACRToken{}, errors.New("Token: no connector store wired, so the registry cannot be authenticated")
	}
	list, err := s.connectors.List(ctx, true)
	if err != nil {
		return imagevuln.ACRToken{}, fmt.Errorf("Token: %w", err)
	}
	var last error
	tried := 0
	for _, c := range list {
		if c.Type != connector.TypeAzure && c.Type != connector.TypeAzureTenant {
			continue
		}
		full, err := s.connectors.Get(ctx, c.ID)
		if err != nil {
			return imagevuln.ACRToken{}, fmt.Errorf("Token: connector %s: %w", c.ID, err)
		}
		tried++
		tok, exp, err := s.mint(ctx, full.Config, loginServer)
		if err != nil {
			last = err
			continue
		}
		return imagevuln.ACRToken{RefreshToken: tok, ExpiresAt: exp}, nil
	}
	if tried == 0 {
		return imagevuln.ACRToken{}, errors.New("Token: no enabled Azure connector, so the image's Azure Container Registry cannot be authenticated")
	}
	return imagevuln.ACRToken{}, fmt.Errorf("Token: no Azure connector could authenticate to %s: %w", loginServer, last)
}
