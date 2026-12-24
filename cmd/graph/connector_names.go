package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// connectorNames gives the asset service the connectors' display names, read
// without decrypting any config, so an image's owner reason names the GitHub
// connector a person configured.
func connectorNames(svc *connector.Service) asset.ConnectorNames {
	return func(ctx context.Context) (map[string]string, error) {
		conns, err := svc.List(ctx, false)
		if err != nil {
			return nil, fmt.Errorf("connector names: %w", err)
		}
		out := make(map[string]string, len(conns))
		for _, c := range conns {
			out[c.ID] = c.Name
		}
		return out, nil
	}
}
