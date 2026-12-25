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

// EdgeClaimsIdentity is an identity a Kubernetes object is annotated with and
// the cloud refuses: the role's trust policy was read and does not admit the
// ServiceAccount. It is a claim edge in graphschema — stored, never followed.
const EdgeClaimsIdentity = "claims_identity"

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
//	executes_as      confidence=high   basis=trust_policy            the trust policy admits the ServiceAccount (IRSATrust links them)
//	executes_as      confidence=medium basis=annotation_unverified   the trust side could not be checked
//	claims_identity  confidence=low    basis=annotation_not_trusted  the trust policy was read and does not admit it
//
// An unverified annotation stays executes_as: dropping it would hide real
// paths wherever the trust document was not collected. A refused one is
// emitted as claims_identity instead, for the pod and for its ServiceAccount
// alike (the same claim, so the pod cannot reach the role through the
// ServiceAccount either). A ServiceAccount in `dev` annotated with a
// prod-admin role that admits only `prod:admin` would otherwise put that role
// one hop from every pod in `dev`: every reader keys on the edge type, so the
// type is what keeps the claim out of reach, blast radius and risk while it
// stays stored to explain why the role is not counted. Edges from a
// cloud-configured execution role (Lambda, ECS, GCE, Azure) carry neither
// property. A GKE annotation is always unverified (see GCPWorkloadIdentity),
// so it is always executes_as.
//
// # A verdict that turns to refused takes up to 48 hours to stop counting
//
// Edges are never deleted, only left to age out of the freshness window
// (graphschema.EdgeFreshnessCond). When a trust policy is tightened, or first
// read, the executes_as edge emitted before stops being re-stamped but stays
// readable — and Reach — for up to 48 hours beside the new claims_identity
// edge. Nothing lets a rule retract an edge it emitted: asset.RetireAssets
// deletes edges only by endpoint, on proof that the asset itself is gone. The
// opposite change is immediate, since the stale claim is not followed.
type ExecutesAs struct{}

// How well an annotation-derived edge is backed by the cloud side.
const (
	basisTrustPolicy          = "trust_policy"
	basisAnnotationUnverified = "annotation_unverified"
	basisAnnotationNotTrusted = "annotation_not_trusted"
)

func (ExecutesAs) Name() string { return "executes_as" }

func (ExecutesAs) InterestedIn() []string {
	return []string{
		"lambda_function", "gce_instance", "ecs_service", "cloud_function",
		// A task definition no service runs, run as a standalone or scheduled task.
		"ecs_task_definition",
		"cloudrun_service", // Cloud Run — exec_role populated by the collector
		// k8s_service_account carries its IRSA role annotation as exec_role
		// (collect/kubernetes/rbac.go), so an annotation change must recompute.
		"k8s_pod", "k8s_service_account", "azure_webapp", "azure_function", "azure_vm",
		"iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity",
		// The cluster's OIDC issuer ties a ServiceAccount to the role's trust
		// policy; without it the trust check cannot confirm an annotation.
		"eks_cluster",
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
			principal, ok := g.AssetByID(target)
			if !ok {
				continue
			}
			props := map[string]string{
				"origin": edgeOrigin,
				"rule":   "executes_as",
			}
			edgeType := EdgeExecutesAs
			if claimedByAnnotation(w.Type) {
				verdict := irsaUnverified
				if principal.Type == "iam_role" {
					if !irsaBuilt {
						irsa, irsaBuilt = newIRSAVerifier(g), true
					}
					if saID, ok := annotatedServiceAccountID(w); ok {
						verdict = irsa.verdict(saID, principal)
					}
				}
				props["confidence"], props["basis"] = annotationBacking(verdict)
				if verdict == irsaNotTrusted {
					edgeType = EdgeClaimsIdentity
				}
			}
			if !yield(asset.Edge{
				SrcID: w.ID, SrcType: w.Type,
				// The principal's own type: an Azure managed identity or service
				// principal is not an iam_role.
				DstID: target, DstType: principal.Type,
				EdgeType:   edgeType,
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
	case "k8s_pod", "k8s_service_account":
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
