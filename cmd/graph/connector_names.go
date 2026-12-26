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

// kubernetesScopes gives the asset service the Kubernetes scope registry with
// each owner's state, for the managed-cluster coverage rule. Only a connector
// whose health is ok counts as having listed its cluster.
func kubernetesScopes(svc *connector.Service) asset.KubernetesScopeSource {
	return func(ctx context.Context) ([]asset.KubernetesScope, error) {
		states, err := svc.KubernetesScopeStates(ctx)
		if err != nil {
			return nil, fmt.Errorf("kubernetes scopes: %w", err)
		}
		out := make([]asset.KubernetesScope, len(states))
		for i, s := range states {
			out[i] = asset.KubernetesScope{
				Scope: s.Scope, KubeSystemUID: s.KubeSystemUID,
				ConnectorID: s.ConnectorID, ConnectorName: s.ConnectorName, Enabled: s.Enabled,
				Listed: s.Health == connector.HealthOK, ListingNote: listingNote(s),
			}
		}
		return out, nil
	}
}

// listingNote says why a scope owner's last sync does not count as a full,
// current listing: its health and its sync note.
func listingNote(s connector.KubernetesScopeState) string {
	if s.Health == connector.HealthOK {
		return ""
	}
	note := "last sync " + string(s.Health)
	if s.SyncError != "" {
		note += ": " + s.SyncError
	}
	return note
}
