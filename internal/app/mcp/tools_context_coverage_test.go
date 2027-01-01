package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type coverageConnectors struct{}

type manyCoverageConnectors struct{ coverageConnectors }

func (manyCoverageConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	rows := make([]connector.Connector, 25)
	for i := range rows {
		rows[i] = connector.Connector{ID: fmt.Sprintf("connector-%02d", i), Type: connector.Type("aws")}
	}
	return rows, nil
}

type manyCoverageClaims struct{ bundleTestKnowledge }

func (manyCoverageClaims) GroundRules(context.Context) (*note.Knowledge, error) {
	return &note.Knowledge{Known: true, Claims: make([]note.KnowledgeItem, 25)}, nil
}

func TestContextCoverageBoundsConnectorsAndKnowledge(t *testing.T) {
	h := &Handler{connectors: manyCoverageConnectors{}, knowledge: manyCoverageClaims{}}
	v, err := h.contextCoverage(context.Background(), map[string]any{})
	require.NoError(t, err)
	out := v.(contextCoverageResult)
	connectors := out.Connectors.(map[string]any)
	require.Len(t, connectors["connectors"], 20)
	require.Equal(t, true, connectors["connectors_truncated"])
	require.Equal(t, true, connectors["lower_bound"])
	knowledge := out.Knowledge.(knowledgeList)
	require.Len(t, knowledge.Claims, 20)
	require.True(t, knowledge.Truncated)
}

func (coverageConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return []connector.Connector{
		{ID: "private-id", Name: "private-name", Type: connector.Type("aws"), Enabled: true},
		{ID: "other-id", Name: "other-name", Type: connector.Type("aws"), Enabled: true},
	}, nil
}

func TestContextCoverageManyUncoveredClustersFitsDefaultBudget(t *testing.T) {
	est := newBenchEstate(t)
	est.clusters = asset.ClusterCoverageReport{}
	for i := 0; i < 25; i++ {
		est.clusters.Clusters = append(est.clusters.Clusters, asset.ClusterCoverage{
			ClusterID: fmt.Sprintf("cluster-%02d", i), Name: fmt.Sprintf("cluster-%02d", i), Type: "eks_cluster", AccountID: "111111111111",
			State: asset.ClusterNoConnector, Reason: strings.Repeat("r", 500), Guidance: strings.Repeat("g", 500), Detail: strings.Repeat("d", 500),
		})
	}
	resp, raw, doc := est.mcpCall(context.Background(), est.handler(), "context", "get_context_coverage", map[string]any{})
	require.Nil(t, resp.Error)
	require.Less(t, len(raw), 9500)
	require.NotContains(t, doc, "response_truncated")
	for _, section := range []string{"honesty", "environments", "ownership", "kubernetes", "connectors", "knowledge", "graph"} {
		require.Contains(t, doc, section)
	}
	k := doc["kubernetes"].(map[string]any)
	require.Len(t, k["clusters"], 20)
	require.Equal(t, true, k["clusters_truncated"])
	require.EqualValues(t, 25, k["clusters_uncovered"])
	require.NotEmpty(t, k["guidance"])
	require.NotContains(t, raw, strings.Repeat("r", 500))
	require.NotContains(t, raw, strings.Repeat("g", 500))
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
