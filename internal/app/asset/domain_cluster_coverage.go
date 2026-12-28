package asset

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A managed Kubernetes cluster (EKS, GKE, AKS, OKE) is inventoried by its
// cloud connector, but nothing reads inside it (workloads, pods, RBAC,
// images) unless a Kubernetes connector does. A cluster nothing reads inside
// must never look covered: its missing workloads are unknown, not absent.
//
// Coverage is derived on every read from the cluster asset, the k8s_cluster
// asset a Kubernetes connector writes about the cluster it lists, and the
// Kubernetes scope registry. Nothing stores it, so it cannot drift.

// ClusterCoverageState is whether a Kubernetes connector reads inside a
// managed cluster.
type ClusterCoverageState string

const (
	// ClusterCovered: a Kubernetes connector whose verified scope maps to the
	// cluster listed it in full, recently.
	ClusterCovered ClusterCoverageState = "covered"
	// ClusterNoConnector: no Kubernetes connector's verified scope maps to the
	// cluster.
	ClusterNoConnector ClusterCoverageState = "no_connector"
	// ClusterListingFailed: a connector's scope maps to the cluster, but its
	// last listing failed or was partial, or is no longer current.
	ClusterListingFailed ClusterCoverageState = "listing_failed"
	// ClusterConnectorDisabled: the connector whose scope maps to the cluster
	// is disabled.
	ClusterConnectorDisabled ClusterCoverageState = "connector_disabled"
)

// The reason each uncovered state gives, in plain words.
const (
	ReasonNoKubernetesConnector = "no Kubernetes connector for this cluster"
	ReasonListingFailed         = "connector present but last listing failed or partial"
	ReasonConnectorDisabled     = "connector disabled"
)

// GuidanceConnectEKS and GuidanceConnectKubernetes are what to do about a
// cluster no connector covers. A Kubernetes connector reads an EKS cluster
// in-cluster or from outside it (config mode eks); any other cluster only
// in-cluster.
const (
	GuidanceConnectEKS = "Connect a Kubernetes connector for this cluster: in remote mode (config.mode eks, " +
		"docs/connecting.md#remote-eks-clusters), which reads it from outside, or in-cluster, with a Vulngraph worker " +
		"inside the cluster and the read-only RBAC (docs/connecting.md#kubernetes)."
	GuidanceConnectKubernetes = "Connect a Kubernetes connector for this cluster: in-cluster, with a Vulngraph worker " +
		"inside the cluster and the read-only RBAC (docs/connecting.md#kubernetes). Remote mode reads EKS clusters only."
)

// ConnectGuidance is what to do about a cluster of type t no connector covers.
func ConnectGuidance(t string) string {
	if t == "eks_cluster" {
		return GuidanceConnectEKS
	}
	return GuidanceConnectKubernetes
}

// ClusterUncoveredBlastNote is added to an uncovered cluster's unmeasured
// blast radius: what runs inside it was not read either.
const ClusterUncoveredBlastNote = "its workloads were not read either"

// ManagedClusterTypes are the cloud cluster types coverage is judged for.
func ManagedClusterTypes() []string { return slices.Clone(managedClusterTypes) }

// IsManagedClusterType reports whether coverage is judged for the type.
func IsManagedClusterType(t string) bool { return slices.Contains(managedClusterTypes, t) }

// KubernetesScope is one Kubernetes inventory scope and its owning connector,
// as coverage judges it (connector.KubernetesScopeState, adapted where the
// two domains are wired).
type KubernetesScope struct {
	// Scope is the cluster_name prefix of the cluster's asset IDs.
	Scope string
	// KubeSystemUID is the kube-system UID a listing verified; "" = none yet.
	KubeSystemUID string
	// ConnectorID is the owner, "" when it was deleted.
	ConnectorID   string
	ConnectorName string
	Enabled       bool
	// Listed is true when the owner's last sync completed in full and is
	// fresh (connector health ok); ListingNote says what it is otherwise.
	Listed      bool
	ListingNote string
}

// KubernetesScopeSource reads the scope registry with each owner's state.
type KubernetesScopeSource func(ctx context.Context) ([]KubernetesScope, error)

// ClusterCoverage is one managed cluster's coverage.
type ClusterCoverage struct {
	ClusterID, Name, Type, AccountID, Region string
	State                                    ClusterCoverageState
	// Reason is the state's plain reason ("" when covered), Detail what was
	// observed, Guidance what to do.
	Reason, Detail, Guidance string
	// The connector and scope the state is about, "" when none maps.
	ConnectorID, ConnectorName, Scope string
}

// Covered reports whether a Kubernetes connector reads inside the cluster.
func (c ClusterCoverage) Covered() bool { return c.State == ClusterCovered }

// ClusterCoverageReport is every managed cluster's coverage, uncovered first.
type ClusterCoverageReport struct {
	Clusters []ClusterCoverage
	// Truncated: the cluster read hit its cap, so more clusters exist.
	Truncated bool
}

// Uncovered returns the clusters no connector reads inside.
func (r ClusterCoverageReport) Uncovered() []ClusterCoverage {
	out := []ClusterCoverage{}
	for _, c := range r.Clusters {
		if !c.Covered() {
			out = append(out, c)
		}
	}
	return out
}

// Of returns one cluster's coverage.
func (r ClusterCoverageReport) Of(id string) (ClusterCoverage, bool) {
	for _, c := range r.Clusters {
		if c.ClusterID == id {
			return c, true
		}
	}
	return ClusterCoverage{}, false
}

// identityless are the cluster types no Kubernetes connector can be matched to
// yet: their cloud asset carries nothing the connector also observes.
var identityless = map[string]string{
	"azure_aks_cluster": "AKS",
	"oci_oke_cluster":   "OKE",
}

// DeriveClusterCoverage is the coverage rule. A managed cluster is covered
// only when a k8s_cluster asset proves the same physical cluster (its OIDC
// issuer equals the cloud cluster's, or for GKE its issuer names the cluster's
// asset ID), that asset's scope is owned by a live connector that verified the
// same kube-system UID, the connector is enabled and its last sync is healthy,
// and the listing is fresh. A cluster_name that merely matches the cloud name
// proves nothing. Of several candidates the best state wins.
func DeriveClusterCoverage(clusters, k8s []Asset, scopes []KubernetesScope, now time.Time) []ClusterCoverage {
	byScope := make(map[string]KubernetesScope, len(scopes))
	for _, s := range scopes {
		byScope[s.Scope] = s
	}
	out := make([]ClusterCoverage, 0, len(clusters))
	for _, c := range clusters {
		cov := ClusterCoverage{ClusterID: c.ID, Name: c.Name, Type: c.Type, AccountID: c.AccountID, Region: c.Region}
		best, matched := noCandidate(c), false
		for _, k := range k8s {
			if !sameCluster(c, k) {
				continue
			}
			// A matching listing says more than no match, even when it too
			// finds no live connector.
			if cand := judgeCandidate(k, byScope, now); !matched || rank(cand.State) < rank(best.State) {
				best, matched = cand, true
			}
		}
		cov.State, cov.Detail, cov.ConnectorID, cov.ConnectorName, cov.Scope = best.State, best.Detail, best.ConnectorID, best.ConnectorName, best.Scope
		cov.Reason, cov.Guidance = reasonAndGuidance(best, c.Type)
		out = append(out, cov)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Covered() != out[j].Covered() {
			return !out[i].Covered()
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ClusterID < out[j].ClusterID
	})
	return out
}

// noCandidate is a cluster's state when no k8s_cluster matches it.
func noCandidate(c Asset) ClusterCoverage {
	cov := ClusterCoverage{State: ClusterNoConnector}
	switch {
	case identityless[c.Type] != "":
		cov.Detail = fmt.Sprintf("Vulngraph cannot match an %s cluster to a Kubernetes connector yet, so its workloads are not read", identityless[c.Type])
	case c.Type == "eks_cluster" && normalizeIssuer(c.Metadata["oidc_issuer"]) == "":
		cov.Detail = "the cluster's OIDC issuer was not read, so no Kubernetes connector can be matched to it"
	default:
		cov.Detail = "no Kubernetes connector has listed a cluster with this cluster's identity"
	}
	return cov
}

// sameCluster reports whether the k8s_cluster asset k describes the cloud
// cluster c, by what the cluster states about itself.
func sameCluster(c, k Asset) bool {
	if iss := normalizeIssuer(c.Metadata["oidc_issuer"]); iss != "" && iss == normalizeIssuer(k.Metadata["oidc_issuer"]) {
		return true
	}
	return c.Type == "gke_cluster" && k.Metadata["cloud_cluster_id"] == c.ID
}

// judgeCandidate is the state one matching k8s_cluster asset gives.
func judgeCandidate(k Asset, byScope map[string]KubernetesScope, now time.Time) ClusterCoverage {
	scope := strings.TrimSuffix(k.ID, "/cluster")
	cov := ClusterCoverage{Scope: scope}
	s, ok := byScope[scope]
	switch {
	case !ok || s.ConnectorID == "":
		cov.State = ClusterNoConnector
		cov.Detail = fmt.Sprintf("the Kubernetes connector that listed it as %q no longer exists", scope)
		return cov
	case s.KubeSystemUID != "" && k.Metadata["kube_system_uid"] != "" && s.KubeSystemUID != k.Metadata["kube_system_uid"]:
		cov.State = ClusterNoConnector
		cov.Detail = fmt.Sprintf("scope %q is verified against a different cluster (kube-system UID)", scope)
		return cov
	}
	cov.ConnectorID, cov.ConnectorName = s.ConnectorID, s.ConnectorName
	switch {
	case !s.Enabled:
		cov.State = ClusterConnectorDisabled
		cov.Detail = fmt.Sprintf("Kubernetes connector %q is disabled, so it no longer lists the cluster", s.ConnectorName)
	case s.KubeSystemUID == "":
		cov.State = ClusterListingFailed
		cov.Detail = fmt.Sprintf("Kubernetes connector %q has not verified the cluster's kube-system UID", s.ConnectorName)
	case !s.Listed:
		cov.State = ClusterListingFailed
		cov.Detail = fmt.Sprintf("Kubernetes connector %q: %s", s.ConnectorName, s.ListingNote)
	case !k.LastSeen.After(now.Add(-graphschema.EdgeFreshnessWindow)):
		cov.State = ClusterListingFailed
		cov.Detail = fmt.Sprintf("Kubernetes connector %q last listed the cluster %s, longer ago than %s",
			s.ConnectorName, k.LastSeen.UTC().Format(time.RFC3339), graphschema.EdgeFreshnessWindow)
	default:
		cov.State = ClusterCovered
		cov.Detail = fmt.Sprintf("Kubernetes connector %q lists the cluster's workloads", s.ConnectorName)
	}
	return cov
}

func rank(s ClusterCoverageState) int {
	switch s {
	case ClusterCovered:
		return 0
	case ClusterListingFailed:
		return 1
	case ClusterConnectorDisabled:
		return 2
	}
	return 3
}

func reasonAndGuidance(c ClusterCoverage, clusterType string) (reason, guidance string) {
	switch c.State {
	case ClusterCovered:
		return "", ""
	case ClusterListingFailed:
		return ReasonListingFailed, fmt.Sprintf("Fix the sync of Kubernetes connector %q (Connectors page); until it lists the cluster in full, its workloads are unknown.", c.ConnectorName)
	case ClusterConnectorDisabled:
		return ReasonConnectorDisabled, fmt.Sprintf("Enable Kubernetes connector %q to read the cluster's workloads again.", c.ConnectorName)
	}
	return ReasonNoKubernetesConnector, ConnectGuidance(clusterType)
}

// IsKubernetesType reports whether only a Kubernetes connector collects
// assets of the type (k8s_pod, k8s_deployment, k8s_service_account, ...):
// inside a managed cluster no such connector reads, there are none to count.
func IsKubernetesType(t string) bool { return strings.HasPrefix(t, "k8s_") }

// ClusterCoverageUnreadGap is CollectionGap's text when the coverage report
// itself could not be read.
const ClusterCoverageUnreadGap = "whether a Kubernetes connector reads inside every managed cluster could not be read, " +
	"so a 0 or an empty list of Kubernetes assets here is not proof that none run"

// CollectionGap says what a count or list of Kubernetes assets misses: the
// managed clusters (of those keep admits) no Kubernetes connector reads
// inside, whose workloads, pods, service accounts and RBAC were never
// collected. "" when every cluster is covered or none is known.
func (r ClusterCoverageReport) CollectionGap(keep func(ClusterCoverage) bool) string {
	total := 0
	var uncovered []ClusterCoverage
	for _, c := range r.Clusters {
		if keep != nil && !keep(c) {
			continue
		}
		total++
		if !c.Covered() {
			uncovered = append(uncovered, c)
		}
	}
	if len(uncovered) == 0 && !r.Truncated {
		return ""
	}
	more := ""
	if r.Truncated {
		more = "; more managed clusters exist than were read, so more may be uncovered"
	}
	if len(uncovered) == 0 {
		return "Kubernetes coverage was read for only some managed clusters" + more
	}
	why := gapReasons(uncovered)
	if len(uncovered) == total {
		return fmt.Sprintf("no Kubernetes connector reads inside any of the %d known managed clusters (%s), so their workloads, pods, "+
			"service accounts and RBAC were never collected: a 0 or an empty list of Kubernetes assets here is not a count "+
			"(the Connectors page lists the clusters and what to connect)%s", total, why, more)
	}
	return fmt.Sprintf("%d of the %d known managed clusters have no Kubernetes connector reading inside them (%s), so their workloads, pods, "+
		"service accounts and RBAC were never collected: a count or list of Kubernetes assets here leaves them out "+
		"(the Connectors page lists the clusters and what to connect)%s", len(uncovered), total, why, more)
}

// gapReasons counts the uncovered clusters by reason, in first-seen order:
// "16 no Kubernetes connector for this cluster".
func gapReasons(cs []ClusterCoverage) string {
	var order []string
	n := map[string]int{}
	for _, c := range cs {
		if n[c.Reason] == 0 {
			order = append(order, c.Reason)
		}
		n[c.Reason]++
	}
	parts := make([]string, 0, len(order))
	for _, r := range order {
		parts = append(parts, fmt.Sprintf("%d %s", n[r], r))
	}
	return strings.Join(parts, ", ")
}

// UncoveredBlastReason is an uncovered cluster's addition to its unmeasured
// blast radius reason: "" when covered.
func (c ClusterCoverage) UncoveredBlastReason() string {
	if c.Covered() {
		return ""
	}
	return ClusterUncoveredBlastNote + " (" + c.Reason + "), so what runs inside it is unknown"
}
