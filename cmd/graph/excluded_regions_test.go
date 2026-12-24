package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type stubConnectors []connector.Connector

func (s stubConnectors) List(context.Context, bool) ([]connector.Connector, error) { return s, nil }

// Only an admin's exclusions are excluded scopes: a region excluded as
// unreachable never had inventory to set aside.
func TestExcludedRegionAdapters(t *testing.T) {
	conns := stubConnectors{
		{ID: "c1", ExcludedRegions: []string{"ap-east-1"}, UnreachableRegions: []string{"me-south-1"}},
		{ID: "c2", UnreachableRegions: []string{"me-south-1"}},
	}
	byConnector, err := excludedRegionsByConnector(conns)(context.Background())
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"c1": {"ap-east-1"}}, byConnector)
	scopes, err := excludedFindingScopes(conns)(context.Background())
	require.NoError(t, err)
	require.Equal(t, []finding.ExcludedScope{{ConnectorID: "c1", Region: "ap-east-1"}}, scopes)
}
