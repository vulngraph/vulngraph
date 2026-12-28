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

// k8sSummary holds no Kubernetes asset at all.
type k8sSummary struct{}

func (k8sSummary) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"eks_cluster": 2}}, nil
}

// A Kubernetes count or list while no Kubernetes connector reads inside a
// managed cluster says the 0 is not a count, on run_cypher and list_assets
// alike; a list of another type says nothing about clusters.
func TestKubernetesAnswersNameUncoveredClusters(t *testing.T) {
	cc := fakeClusterCoverage{report: uncoveredReport()}
	h := cypherHandler(runsCountCypher{}).WithAssetSummary(k8sSummary{}).WithClusterCoverage(cc).WithAssetList(&fakeLister{})
	gap := uncoveredReport().CollectionGap(nil)
	require.Contains(t, gap, "1 of the 2 known managed clusters have no Kubernetes connector")

	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (w:K8sWorkload) RETURN count(w) AS c"})
	require.Contains(t, out["warnings"], gap)

	list := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "list_assets", map[string]any{"type": "k8s_deployment"})))
	require.Equal(t, gap, list["collection_gap"])
	list = fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "list_assets", map[string]any{"type": "ec2_instance"})))
	require.NotContains(t, list, "collection_gap")

	failed := cypherHandler(runsCountCypher{}).WithClusterCoverage(fakeClusterCoverage{err: errors.New("ch down")}).WithAssetList(&fakeLister{})
	list = fencedBody(t, rpcCtx(t, viewerCtx(), failed, toolCall(t, "list_assets", map[string]any{"provider": "kubernetes"})))
	require.Equal(t, asset.ClusterCoverageUnreadGap, list["collection_gap"], "unread coverage is unknown, never covered")
}
