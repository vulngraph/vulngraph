package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/go-containerregistry/pkg/authn"
	"golang.org/x/oauth2"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectgcp "github.com/vulngraph/vulngraph/internal/collect/gcp"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

var errNoGCPConnector = errors.New("no enabled GCP connector")

const garScope = "https://www.googleapis.com/auth/cloud-platform"

type garTokenSource struct {
	connectors connectorLister
	source     func(context.Context, map[string]string, ...string) (oauth2.TokenSource, error)
}

func newGARTokenSource(connectors connectorLister) *garTokenSource {
	return &garTokenSource{connectors: connectors, source: collectgcp.TokenSource}
}

func (s *garTokenSource) Token(ctx context.Context, _ string) (imagevuln.GARToken, error) {
	if s.connectors == nil {
		return imagevuln.GARToken{}, errNoGCPConnector
	}
	list, err := s.connectors.List(ctx, true)
	if err != nil {
		return imagevuln.GARToken{}, fmt.Errorf("Token: list connectors: %w", err)
	}
	seen := map[string]bool{}
	var last error
	found := false
	for _, c := range list {
		if c.Type != connector.TypeGCP && c.Type != connector.TypeGCPOrg {
			continue
		}
		found = true
		full, err := s.connectors.Get(ctx, c.ID)
		if err != nil {
			last = fmt.Errorf("connector %s: %w", c.ID, err)
			continue
		}
		key := full.Config[connector.ChildKeyOrgConnectorID]
		if c.Type == connector.TypeGCPOrg {
			key = c.ID
		}
		if key != "" {
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		ts, err := s.source(ctx, full.Config, garScope)
		if err == nil {
			var tok *oauth2.Token
			tok, err = ts.Token()
			if err == nil && tok != nil && tok.Valid() {
				return imagevuln.GARToken{AccessToken: tok.AccessToken, ExpiresAt: tok.Expiry}, nil
			}
			if err == nil {
				err = errors.New("empty or expired token")
			}
		}
		last = fmt.Errorf("connector %s: %w", c.ID, err)
	}
	if !found {
		return imagevuln.GARToken{}, errNoGCPConnector
	}
	return imagevuln.GARToken{}, fmt.Errorf("Token: no GCP connector could authenticate: %w", last)
}

// Only a missing connector falls through to ADC; configured credential errors
// stay visible rather than silently switching identities.
type optionalGARKeychain struct{ *imagevuln.GARKeychain }

func (k *optionalGARKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), target)
}

func (k *optionalGARKeychain) ResolveContext(ctx context.Context, target authn.Resource) (authn.Authenticator, error) {
	a, err := k.GARKeychain.ResolveContext(ctx, target)
	if errors.Is(err, errNoGCPConnector) {
		return authn.Anonymous, nil
	}
	if err != nil {
		return nil, fmt.Errorf("optionalGARKeychain: %w", err)
	}
	return a, nil
}
