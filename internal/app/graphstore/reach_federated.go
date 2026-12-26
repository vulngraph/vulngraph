package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// eksTrustUnread returns the IAM roles whose trust federates to an EKS
// cluster's OIDC provider (asset.TrustsEKSOIDC) with no ServiceAccount the
// graph holds federating into them. Correlation draws that edge
// (correlate.IRSATrust) only from a ServiceAccount a Kubernetes connector
// read, so a cluster with no workload inventory leaves the pods that can
// enter the role outside the graph. Whether any of them is internet-facing
// is unknown, so not reaching the role is no measurement: signalsFor serves
// it ReachUnknown, never ReachNone.
//
// federated_provider names the first provider the trust recognises, so a role
// trusted by a read cluster and an unread one is judged by the read one.
func eksTrustUnread(assets []asset.Asset, edges []asset.Edge) map[string]bool {
	out := map[string]bool{}
	for _, a := range assets {
		if a.Type == "iam_role" && asset.TrustsEKSOIDC(a.Metadata["federated_trust"], a.Metadata["federated_provider"]) {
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
