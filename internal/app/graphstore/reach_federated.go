package graphstore

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// eksTrustUnread returns the IAM roles whose trust federates to an EKS
// cluster's OIDC provider (asset.TrustsEKSOIDC) that no Kubernetes connector
// reads, with no ServiceAccount the graph holds federating into them.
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
func eksTrustUnread(assets []asset.Asset, edges []asset.Edge, view time.Time) map[string]bool {
	read := readClusterIssuers(assets, view)
	out := map[string]bool{}
	for _, a := range assets {
		if a.Type != "iam_role" {
			continue
		}
		if iss := asset.EKSTrustIssuer(a.Metadata["federated_trust"], a.Metadata["federated_provider"]); iss != "" && !read[iss] {
			out[a.ID] = true
		}
	}
	if len(out) == 0 {
		return out
	}
	for _, e := range edges {
		if e.EdgeType == "federated_access" && e.SrcType == "k8s_service_account" {
			delete(out, e.DstID)
		}
	}
	return out
}

// readClusterIssuers is the OIDC issuers of the clusters a Kubernetes
// connector read recently: each fresh k8s_cluster's oidc_issuer. A zero view
// vouches for no cluster.
func readClusterIssuers(assets []asset.Asset, view time.Time) map[string]bool {
	out := map[string]bool{}
	if view.IsZero() {
		return out
	}
	for _, a := range assets {
		if !readCluster(a) || !a.LastSeen.After(view.Add(-graphschema.EdgeFreshnessWindow)) {
			continue
		}
		out[asset.NormalizedIssuer(a.Metadata["oidc_issuer"])] = true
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
