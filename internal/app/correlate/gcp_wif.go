package correlate

import (
	"iter"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// GCPWorkloadIdentity discovers Kubernetes ServiceAccounts annotated with
// "iam.gke.io/gcp-service-account" (GKE Workload Identity Federation) and
// links the K8s SA to the GCP service account with two edges:
//
//   - federated_access: the trust relationship itself, for "who federates into
//     this identity" queries alongside GitHub OIDC and IRSA.
//   - executes_as: the reach edge. A pod running as the K8s SA obtains the
//     GCP SA's token from the metadata server with no further authentication,
//     so an exposed pod reaches the GCP SA. federated_access is deliberately
//     not a Reach type (it is IdP-gated for GitHub OIDC), so without this edge
//     pod -[executes_as]-> K8s SA ended the chain. This mirrors EKS IRSA, whose
//     eks.amazonaws.com/role-arn annotation becomes the SA's exec_role and an
//     executes_as edge via the ExecutesAs rule.
//
// This closes the K8s → GCP attack path: a compromised pod running as a K8s SA
// with WIF enabled can impersonate the bound GCP SA and access GCP resources.
//
// Annotation key: iam.gke.io/gcp-service-account
// Annotation value: <name>@<project>.iam.gserviceaccount.com
//
// The GCP SA must be present in the inventory (collected by the GCP connector)
// for an edge to be emitted — we never emit edges to dangling IDs.
//
// The annotation is a claim: GCP honours it only if the GCP SA's own IAM policy
// grants roles/iam.workloadIdentityUser to this Kubernetes SA, and the GCP
// collector does not read per-service-account IAM policies. Both edges
// therefore carry confidence=medium, basis=annotation_unverified (see
// ExecutesAs) until that binding is collected. With no binding to read there
// is no refused verdict, so this rule never emits claims_identity: an
// unverified claim stays executes_as.
type GCPWorkloadIdentity struct{}

func (GCPWorkloadIdentity) Name() string { return "gcp_workload_identity" }

func (GCPWorkloadIdentity) InterestedIn() []string {
	return []string{"k8s_service_account", "gcp_service_account"}
}

func (r GCPWorkloadIdentity) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (GCPWorkloadIdentity) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {

		for _, sa := range g.K8sServiceAccounts() {
			gcpSAEmail := sa.Metadata["iam.gke.io/gcp-service-account"]
			if gcpSAEmail == "" {
				continue
			}
			// Only emit the edge when the GCP SA is actually present in the inventory
			// so we don't produce dangling references.
			gcpSAID := "serviceAccount:" + gcpSAEmail
			if !g.IsPrincipal(gcpSAID) {
				continue
			}
			for _, edgeType := range []string{EdgeFederatedAccess, EdgeExecutesAs} {
				if !yield(asset.Edge{
					SrcID: sa.ID, SrcType: "k8s_service_account",
					DstID: gcpSAID, DstType: "gcp_service_account",
					EdgeType: edgeType,
					Properties: map[string]string{
						"origin":     edgeOrigin,
						"rule":       "gcp_workload_identity",
						"trust_type": "gke_wif",
						"annotation": gcpSAEmail,
						"confidence": confidenceMedium,
						"basis":      basisAnnotationUnverified,
					},
				}) {
					return
				}
			}
		}
	}
}
