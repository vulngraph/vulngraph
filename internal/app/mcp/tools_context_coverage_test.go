package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type coverageConnectors struct{}

func (coverageConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return []connector.Connector{
		{ID: "private-id", Name: "private-name", Type: connector.Type("aws"), Enabled: true},
		{ID: "other-id", Name: "other-name", Type: connector.Type("aws"), Enabled: true},
	}, nil
}
func (coverageConnectors) AllScopeReads(context.Context) (map[string]connector.ScopeReads, error) {
	return nil, nil
}
func (coverageConnectors) AccountsByConnector(context.Context) (map[string]string, error) {
	return map[string]string{"private-id": "111", "other-id": "222"}, nil
}

func TestContextCoverageWithholdsAcrossAccountsAndConnectorIdentifiers(t *testing.T) {
	r := asset.ClusterCoverageReport{Clusters: []asset.ClusterCoverage{
		{ClusterID: "cluster1", Name: "cluster1", AccountID: "111", State: asset.ClusterCovered, ConnectorID: "private-id", ConnectorName: "private-name", Scope: "private-scope", Detail: `Kubernetes connector "private-name" lists workloads`},
		{ClusterID: "cluster2", Name: "other-account-cluster", AccountID: "222", State: asset.ClusterNoConnector},
	}}
	h := &Handler{assets: contextAssets{rows: []asset.Asset{{ID: "cluster1", AccountID: "111"}, {ID: "cluster2", AccountID: "222"}}}, connectors: coverageConnectors{}, clusterCoverage: fakeClusterCoverage{report: r}}
	sc, _ := estatescope.New([]string{"111"})
	got, err := h.contextCoverage(estatescope.With(context.Background(), sc), map[string]any{})
	require.NoError(t, err)
	out := got.(contextCoverageResult)
	require.False(t, out.Honesty.ConnectorsKnown)
	require.False(t, out.Honesty.OwnershipKnown)
	require.False(t, out.Honesty.GraphKnown)
	require.True(t, out.Honesty.KubernetesKnown)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	for _, secret := range []string{"private-id", "private-name", "private-scope", "other-id", "other-name", "other-account-cluster", "cluster2"} {
		require.NotContains(t, string(b), secret)
	}
	require.Contains(t, string(b), "cluster1")
}

func TestContextCoverageUnavailableSourcesAreUnknown(t *testing.T) {
	h := &Handler{}
	got, err := h.contextCoverage(context.Background(), map[string]any{})
	require.NoError(t, err)
	out := got.(contextCoverageResult)
	require.False(t, out.Honesty.ConnectorsKnown)
	require.False(t, out.Honesty.OwnershipKnown)
	require.False(t, out.Honesty.KubernetesKnown)
	require.False(t, out.Honesty.KnowledgeKnown)
	require.False(t, out.Honesty.GraphKnown)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	require.True(t, len(b) > 10 && string(b[:11]) == `{"honesty":`)
}
