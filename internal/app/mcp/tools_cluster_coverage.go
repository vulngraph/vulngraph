package mcp

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ClusterCoverageReader derives whether a Kubernetes connector reads inside
// each managed cluster. *asset.Service implements it; the REST route
// GET /api/assets/kubernetes-coverage serves the same report.
type ClusterCoverageReader interface {
	ClusterCoverage(ctx context.Context) (asset.ClusterCoverageReport, error)
}

// WithClusterCoverage adds kubernetes_coverage to get_asset_context on a
// managed cluster and uncovered_clusters to list_connectors. Without it
// both say coverage is unknown.
func (h *Handler) WithClusterCoverage(r ClusterCoverageReader) *Handler {
	h.clusterCoverage = r
	return h
}

// clusterCoverageDescription is what get_asset_context says on a cluster.
const clusterCoverageDescription = "On a managed Kubernetes cluster (eks_cluster, gke_cluster, azure_aks_cluster, oci_oke_cluster), kubernetes_coverage says whether a Kubernetes connector reads inside it, " +
	"as one GET /api/assets/kubernetes-coverage row: covered false means its workloads, pods, RBAC and images were NOT READ (state no_connector, listing_failed or connector_disabled; reason, detail and guidance say why and what to do), never that it runs nothing; " +
	"kubernetes_coverage_known false means that could not be read. Its blast_radius_reason then also says its workloads were not read."

// connectorCoverageDescription is what list_connectors says about clusters.
const connectorCoverageDescription = " uncovered_clusters lists the managed Kubernetes clusters no Kubernetes connector reads inside (the Connectors page's list, " +
	"rows of GET /api/assets/kubernetes-coverage?uncovered=true, each with reason and guidance), and clusters_total and clusters_uncovered count every managed cluster; " +
	"uncovered_clusters_known false means coverage could not be read, never that every cluster is covered."

// addClusterCoverage adds a managed cluster's Kubernetes coverage. An
// account-limited credential is not shown which connector it is about.
func (h *Handler) addClusterCoverage(ctx context.Context, out map[string]any, a asset.Asset) {
	if !asset.IsManagedClusterType(a.Type) {
		return
	}
	if h.clusterCoverage == nil {
		out["kubernetes_coverage_known"] = false
		return
	}
	r, err := h.clusterCoverage.ClusterCoverage(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context cluster coverage unavailable")
		out["kubernetes_coverage_known"] = false
		return
	}
	c, ok := r.Of(a.ID)
	if !ok {
		out["kubernetes_coverage_known"] = false
		return
	}
	row := asset.NewClusterCoverageRow(c)
	if scopeAccounts(ctx) != nil {
		row.ConnectorID, row.ConnectorName, row.Scope = "", "", ""
	}
	out["kubernetes_coverage_known"], out["kubernetes_coverage"] = true, row
}

// addUncoveredClusters adds list_connectors' uncovered managed clusters.
func (h *Handler) addUncoveredClusters(ctx context.Context, out map[string]any) {
	if h.clusterCoverage == nil {
		out["uncovered_clusters_known"] = false
		return
	}
	r, err := h.clusterCoverage.ClusterCoverage(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("mcp: list_connectors cluster coverage unavailable")
		out["uncovered_clusters_known"] = false
		return
	}
	resp := asset.NewClusterCoverageResponse(r, func(c asset.ClusterCoverage) bool { return !c.Covered() })
	out["uncovered_clusters_known"], out["uncovered_clusters"] = true, resp.Clusters
	out["clusters_total"], out["clusters_uncovered"], out["clusters_truncated"] = resp.Total, resp.Uncovered, resp.Truncated
}

// kubernetesCollectionGap is list_assets' collection_gap: the managed
// clusters, of the caller's accounts, whose Kubernetes assets no connector
// collected (asset.ClusterCoverageReport.CollectionGap).
func (h *Handler) kubernetesCollectionGap(ctx context.Context) string {
	if h.clusterCoverage == nil {
		return asset.ClusterCoverageUnreadGap
	}
	r, err := h.clusterCoverage.ClusterCoverage(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("mcp: list_assets cluster coverage unavailable")
		return asset.ClusterCoverageUnreadGap
	}
	var keep func(asset.ClusterCoverage) bool
	if accounts := scopeAccounts(ctx); accounts != nil {
		keep = func(c asset.ClusterCoverage) bool { return slices.Contains(accounts, c.AccountID) }
	}
	return r.CollectionGap(keep)
}
