package graphstore

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// eksTrustUnread returns the IAM roles whose trust federates to an EKS
// cluster's OIDC provider (asset.TrustsEKSOIDC) that no Kubernetes connector
// reads, with no ServiceAccount of a read cluster federating into them.
// Correlation draws that edge (correlate.IRSATrust) only from a ServiceAccount
// a Kubernetes connector read, so a cluster with no workload inventory leaves
// the pods that can enter the role outside the graph. Whether any of them is
// internet-facing is unknown, so not reaching the role is no measurement:
// signalsFor serves it ReachUnknown, never ReachNone.
//
// A cluster is read when a k8s_cluster the connector wrote names the role's
// issuer, claims every namespace's ServiceAccounts listed, and was seen within
// the edge freshness window of the sweep's view (readClusterIssuers): a role
// none of them federates into is measured unreachable through it.
//
// federated_provider names the first provider the trust recognises, so a role
// trusted by a read cluster and an unread one is judged by the first.
//
// A ServiceAccount federating into the role measures it only when that
// ServiceAccount's own cluster is read: one from a cluster whose ServiceAccounts
// were listed in part leaves the others, which may front internet-facing pods,
// unread, so the role stays unknown.
func eksTrustUnread(assets []asset.Asset, edges []asset.Edge, view time.Time) map[string]bool {
	read := readClusters(assets, view)
	out := map[string]bool{}
	saCluster := map[string]string{}
	for _, a := range assets {
		switch a.Type {
		case "k8s_service_account":
			saCluster[a.ID] = a.Region
		case "iam_role":
			if iss := asset.EKSTrustIssuer(a.Metadata["federated_trust"], a.Metadata["federated_provider"]); iss != "" && !read.issuers[iss] {
				out[a.ID] = true
			}
		}
	}
	if len(out) == 0 {
		return out
	}
	for _, e := range edges {
		if e.EdgeType != "federated_access" || e.SrcType != "k8s_service_account" {
			continue
		}
		if cluster, ok := saCluster[e.SrcID]; ok && read.clusters[cluster] {
			delete(out, e.DstID)
		}
	}
	return out
}

// readClusterSet is the clusters a Kubernetes connector read recently, by OIDC
// issuer and by cluster name (the Region its ServiceAccounts carry).
type readClusterSet struct {
	issuers  map[string]bool
	clusters map[string]bool
}

// readClusters is the fresh k8s_clusters readCluster accepts. A zero view
// vouches for no cluster.
func readClusters(assets []asset.Asset, view time.Time) readClusterSet {
	out := readClusterSet{issuers: map[string]bool{}, clusters: map[string]bool{}}
	if view.IsZero() {
		return out
	}
	for _, a := range assets {
		if !readCluster(a) || !a.LastSeen.After(view.Add(-graphschema.EdgeFreshnessWindow)) {
			continue
		}
		out.issuers[asset.NormalizedIssuer(a.Metadata["oidc_issuer"])] = true
		if a.Region != "" {
			out.clusters[a.Region] = true
		}
	}
	return out
}

// readCluster reports a k8s_cluster that names its OIDC issuer and whose
// connector listed every namespace's ServiceAccounts
// (asset.MetaServiceAccountsComplete): a partial list leaves a ServiceAccount
// the trust names unread. filterEngineAssets keeps one so the snapshot path
// sees it too.
func readCluster(a asset.Asset) bool {
	return a.Type == "k8s_cluster" && asset.NormalizedIssuer(a.Metadata["oidc_issuer"]) != "" &&
		a.Metadata["service_accounts_complete"] == "true"
}
