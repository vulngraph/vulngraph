package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// clusterAssets serves every id as an EKS cluster.
type clusterAssets struct{ fakeAssets }

func (clusterAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	return asset.Asset{ID: id, Name: "example", Type: "eks_cluster"}, nil
}

type fakeClusterCoverage struct {
	report asset.ClusterCoverageReport
	err    error
}

func (f fakeClusterCoverage) ClusterCoverage(context.Context) (asset.ClusterCoverageReport, error) {
	return f.report, f.err
}

const coverageTestCluster = "arn:aws:eks:eu-west-1:111111111111:cluster/example"

func uncoveredReport() asset.ClusterCoverageReport {
	return asset.ClusterCoverageReport{Clusters: []asset.ClusterCoverage{
		{ClusterID: coverageTestCluster, Name: "example", Type: "eks_cluster", State: asset.ClusterNoConnector,
			Reason: asset.ReasonNoKubernetesConnector, Detail: "no Kubernetes connector has listed a cluster with this cluster's identity", Guidance: asset.GuidanceConnectEKS},
		{ClusterID: "arn:aws:eks:eu-west-1:111111111111:cluster/covered", Type: "eks_cluster", State: asset.ClusterCovered, ConnectorName: "prod-k8s"},
	}}
}

// get_asset_context and list_connectors say the same thing about a cluster
// as the REST route: the same row, reason and guidance.
func TestClusterCoverage_AssetContextAndConnectorsAgree(t *testing.T) {
	h := NewHandler(clusterAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil,
		metaConnectors{list: connectorFixtures(), log: &reads{}}, nil).
		WithAudit(&fakeAuditSink{}).WithClusterCoverage(fakeClusterCoverage{report: uncoveredReport()})

	ctxOut := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": coverageTestCluster}))
	require.Equal(t, true, ctxOut["kubernetes_coverage_known"])
	cov := ctxOut["kubernetes_coverage"].(map[string]any)
	require.Equal(t, false, cov["covered"])
	require.Equal(t, "no_connector", cov["state"])
	require.Equal(t, asset.ReasonNoKubernetesConnector, cov["reason"])
	require.Equal(t, asset.GuidanceConnectEKS, cov["guidance"])

	conns := fencedBody(t, callTool(t, viewerCtx(), h, "list_connectors", nil))
	require.Equal(t, true, conns["uncovered_clusters_known"])
	require.EqualValues(t, 2, conns["clusters_total"])
	require.EqualValues(t, 1, conns["clusters_uncovered"])
	rows := conns["uncovered_clusters"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, cov, rows[0].(map[string]any), "both tools return the same row")
}

func TestClusterCoverage_UnreadIsUnknownNeverCovered(t *testing.T) {
	for name, cc := range map[string]ClusterCoverageReader{"unwired": nil, "failed": fakeClusterCoverage{err: errors.New("ch down")}} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(clusterAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil,
				metaConnectors{list: connectorFixtures(), log: &reads{}}, nil).WithAudit(&fakeAuditSink{})
			if cc != nil {
				h.WithClusterCoverage(cc)
			}
			ctxOut := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": coverageTestCluster}))
			require.Equal(t, false, ctxOut["kubernetes_coverage_known"])
			require.NotContains(t, ctxOut, "kubernetes_coverage")
			conns := fencedBody(t, callTool(t, viewerCtx(), h, "list_connectors", nil))
			require.Equal(t, false, conns["uncovered_clusters_known"])
			require.NotContains(t, conns, "uncovered_clusters")
		})
	}
}
