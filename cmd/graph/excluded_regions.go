package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// enabledConnectors is the connector read the excluded-region adapters need.
type enabledConnectors interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
}

// excludedRegionsByConnector is, per enabled connector, the regions its admin
// excluded as its last successful sync recorded them.
func excludedRegionsByConnector(conns enabledConnectors) asset.ExcludedRegionsFunc {
	return func(ctx context.Context) (map[string][]string, error) {
		list, err := conns.List(ctx, true)
		if err != nil {
			return nil, fmt.Errorf("excludedRegionsByConnector: %w", err)
		}
		out := map[string][]string{}
		for _, c := range list {
			if len(c.ExcludedRegions) > 0 {
				out[c.ID] = c.ExcludedRegions
			}
		}
		return out, nil
	}
}

// excludedFindingScopes is the same set as compliance's excluded scopes.
func excludedFindingScopes(conns enabledConnectors) finding.ExcludedScopesFunc {
	byConnector := excludedRegionsByConnector(conns)
	return func(ctx context.Context) ([]finding.ExcludedScope, error) {
		m, err := byConnector(ctx)
		if err != nil {
			return nil, err
		}
		var out []finding.ExcludedScope
		for id, regions := range m {
			for _, r := range regions {
				out = append(out, finding.ExcludedScope{ConnectorID: id, Region: r})
			}
		}
		return out, nil
	}
}
