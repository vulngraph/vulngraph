package correlate

import (
	"iter"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// EdgeExecutesAs links a workload (lambda_function, gce_instance, ecs_service, …)
// to the IAM identity it runs as. Combined with can_assume / has_role, this is
// the missing hop that makes an attack chain traversable in one query:
// internet → exposed workload -[executes_as]-> role -[can_assume]-> admin.
const EdgeExecutesAs = "executes_as"

// ExecutesAs emits a workload -[executes_as]-> principal edge for every asset
// that declares the identity it runs as (Metadata["exec_role"], set by the
// collectors to the target principal's node ID — a role ARN for AWS, a
// "serviceAccount:<email>" for GCP). The edge is only emitted when the target
// principal is actually in inventory, so there are no dangling stubs.
//
// # An annotation is a claim, not a grant
//
// For a Kubernetes pod or ServiceAccount exec_role is copied from an annotation
// (eks.amazonaws.com/role-arn), which anyone who can edit the object can set to
// any role. Whether the workload really runs as that role is decided by the
// role's trust policy, so those edges carry how well the claim is backed:
//
//	confidence=high   basis=trust_policy            the trust policy admits the ServiceAccount (IRSATrust links them)
//	confidence=medium basis=annotation_unverified   the trust side could not be checked
//	confidence=low    basis=annotation_not_trusted  the trust policy was read and does not admit it
//
// The edge is kept in every case: dropping it would hide real paths wherever
// the trust document was not collected. Edges from a cloud-configured
// execution role (Lambda, ECS, GCE, Azure) carry neither property.
type ExecutesAs struct{}

// How well an annotation-derived executes_as edge is backed by the cloud side.
const (
	basisTrustPolicy          = "trust_policy"
	basisAnnotationUnverified = "annotation_unverified"
	basisAnnotationNotTrusted = "annotation_not_trusted"
)

func (ExecutesAs) Name() string { return "executes_as" }

func (ExecutesAs) InterestedIn() []string {
	return []string{
		"lambda_function", "gce_instance", "ecs_service", "cloud_function",
		"cloudrun_service", // Cloud Run — exec_role populated by the collector
		// k8s_service_account carries its IRSA role annotation as exec_role
		// (collect/kubernetes/rbac.go), so an annotation change must recompute.
		"k8s_pod", "k8s_deployment", "k8s_service_account", "azure_webapp", "azure_function", "azure_vm",
		"iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity",
	}
}

func (r ExecutesAs) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (ExecutesAs) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		var irsa irsaVerifier
		irsaBuilt := false

		for _, w := range g.ExecWorkloads() {
			target := w.Metadata["exec_role"]
			if target == "" || target == w.ID || !g.IsPrincipal(target) {
				continue
			}
			props := map[string]string{
				"origin": edgeOrigin,
				"rule":   "executes_as",
			}
			if claimedByAnnotation(w.Type) {
				verdict := irsaUnverified
				if role, ok := g.AssetByID(target); ok && role.Type == "iam_role" {
					if !irsaBuilt {
						irsa, irsaBuilt = newIRSAVerifier(g), true
					}
					if saID, ok := annotatedServiceAccountID(w); ok {
						verdict = irsa.verdict(saID, role)
					}
				}
				props["confidence"], props["basis"] = annotationBacking(verdict)
			}
			if !yield(asset.Edge{
				SrcID: w.ID, SrcType: w.Type,
				DstID: target, DstType: principalDstType(target),
				EdgeType:   EdgeExecutesAs,
				Properties: props,
			}) {
				return
			}
		}
	}
}

// claimedByAnnotation reports whether a workload type's exec_role is a
// Kubernetes annotation rather than a cloud-configured execution role.
func claimedByAnnotation(assetType string) bool {
	switch assetType {
	case "k8s_pod", "k8s_deployment", "k8s_service_account":
		return true
	}
	return false
}

// annotatedServiceAccountID returns the ServiceAccount whose token a workload
// presents to the cloud: the ServiceAccount itself, or the one a pod runs
// under. A Deployment's ServiceAccount is not collected.
func annotatedServiceAccountID(w asset.Asset) (string, bool) {
	switch w.Type {
	case "k8s_service_account":
		return w.ID, true
	case "k8s_pod":
		return serviceAccountIDFor(w)
	}
	return "", false
}

// annotationBacking maps a trust verdict to the edge's confidence and basis.
func annotationBacking(v irsaVerdict) (confidence, basis string) {
	switch v {
	case irsaTrusted:
		return confidenceHigh, basisTrustPolicy
	case irsaNotTrusted:
		return confidenceLow, basisAnnotationNotTrusted
	}
	return confidenceMedium, basisAnnotationUnverified
}

// principalDstType labels the edge's destination. GCP service-account node IDs
// are prefixed "serviceAccount:"; everything else is an IAM role ARN.
func principalDstType(id string) string {
	if len(id) >= 15 && id[:15] == "serviceAccount:" {
		return "gcp_service_account"
	}
	return "iam_role"
}
