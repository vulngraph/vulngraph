// Package jobs — GuardDuty EKS runtime findings attach to the Kubernetes pod.
//
// The AWS collector keys a GuardDuty EKS container finding by the cluster's
// ARN (<arn>/pod/<ns>/<pod>/container/<c>), because that is the only cluster
// identity GuardDuty states. The Kubernetes connector keys the same pod by the
// name the operator configured (<cluster>/pod/<ns>/<pod>). The two meet on the
// cluster's OIDC issuer, which both sides publish: eks_cluster.metadata and
// k8s_cluster.metadata ["oidc_issuer"]. This file rewrites the finding onto
// the pod asset only through that exact join, before it is stored.
package jobs

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// podAlignReader is the slice of the asset service the alignment reads.
type podAlignReader interface {
	ListByType(ctx context.Context, assetType string, limit int) ([]asset.Asset, error)
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
	LiveIDs(ctx context.Context, ids []string) ([]string, error)
}

// k8sClusterListLimit bounds the cluster snapshot. A listing that reaches it
// may be missing the cluster, so no alignment is made from it.
const k8sClusterListLimit = 5000

// guardDutyPodRef is what a GuardDuty EKS container resource id names.
type guardDutyPodRef struct {
	clusterARN, namespace, pod, container string
}

// parseGuardDutyPodID splits "<eks arn>/pod/<ns>/<pod>/container/<c>".
func parseGuardDutyPodID(id string) (guardDutyPodRef, bool) {
	arn, rest, ok := strings.Cut(id, "/pod/")
	if !ok || !strings.HasPrefix(arn, "arn:") || !strings.Contains(arn, ":eks:") {
		return guardDutyPodRef{}, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 4 || parts[2] != "container" || parts[0] == "" || parts[1] == "" || parts[3] == "" {
		return guardDutyPodRef{}, false
	}
	return guardDutyPodRef{clusterARN: arn, namespace: parts[0], pod: parts[1], container: parts[3]}, true
}

func normalizeIssuer(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(strings.TrimPrefix(s, "https://"), "/")
}

// podAlignFindings reads the stored findings, so a move made once is kept.
type podAlignFindings interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// alignGuardDutyPods rewrites, in place, each GuardDuty EKS container finding
// whose cluster the Kubernetes connector also collects onto the pod asset
// there: ResourceType k8s_pod, ResourceID <cluster>/pod/<ns>/<pod>. The
// finding id is unchanged, so its history is kept. The original resource id
// and the container name go to metadata.
//
// A first move must be exact or the finding keeps its ARN-keyed id: the EKS
// cluster must state an issuer (this sweep's assets, else the stored asset),
// exactly one k8s_cluster must state the same issuer, and the pod must be in
// the inventory at that id, of type k8s_pod, in that cluster and live.
//
// A move is sticky. A stored finding already moved from this ARN-keyed id
// keeps its pod while the stored pod row exists, live or not: GuardDuty keeps
// listing a finding after its pod is gone, and moving it back would reopen it
// under the ARN, mark it changed and send it through enrichment and alerts
// again, while it was resolved under the pod id.
//
// A read error aligns nothing: the finding is stored as before, unjoined,
// which the next sweep repairs.
func alignGuardDutyPods(ctx context.Context, assets podAlignReader, stored podAlignFindings, swept []asset.Asset, findings []finding.Finding) {
	refs := map[int]guardDutyPodRef{}
	for i, f := range findings {
		if f.Source != guardDutySource || f.ResourceType != "container" {
			continue
		}
		if ref, ok := parseGuardDutyPodID(f.ResourceID); ok {
			refs[i] = ref
		}
	}
	if len(refs) == 0 {
		return
	}
	logger := log.FromContext(ctx)
	sticky, err := movedPods(ctx, stored, findings, refs)
	if err != nil {
		logger.Warn().Err(err).Msg("guardduty pod alignment: stored finding read failed; findings keep their EKS-keyed id")
		return
	}
	fresh, clusterOf, err := joinedPods(ctx, assets, swept, refs)
	if err != nil {
		logger.Warn().Err(err).Msg("guardduty pod alignment: only findings moved before keep their pod")
	}
	want := map[string]bool{}
	for _, id := range fresh {
		want[id] = true
	}
	for _, id := range sticky {
		want[id] = true
	}
	if len(want) == 0 {
		return
	}
	ids := slices.Sorted(maps.Keys(want))
	pods, err := assets.ByIDs(ctx, ids)
	if err != nil {
		logger.Warn().Err(err).Msg("guardduty pod alignment: pod read failed; findings keep their EKS-keyed id")
		return
	}
	live, err := assets.LiveIDs(ctx, ids)
	if err != nil {
		logger.Warn().Err(err).Msg("guardduty pod alignment: pod liveness read failed; findings keep their EKS-keyed id")
		return
	}
	isLive := map[string]bool{}
	for _, id := range live {
		isLive[id] = true
	}
	found := map[string]asset.Asset{}
	for _, p := range pods {
		if p.Type == "k8s_pod" {
			found[p.ID] = p
		}
	}
	aligned := 0
	for i := range refs {
		id := fresh[i]
		p, ok := found[id]
		if !ok || !isLive[id] || p.Region != clusterOf[id] {
			id = sticky[i]
			if p, ok = found[id]; !ok {
				continue
			}
		}
		f := &findings[i]
		if f.Metadata == nil {
			f.Metadata = map[string]string{}
		}
		f.Metadata["guardduty_resource_id"] = f.ResourceID
		f.Metadata["container_name"] = refs[i].container
		f.ResourceID, f.ResourceType, f.ResourceName = id, "k8s_pod", p.Name
		aligned++
	}
	if aligned < len(refs) {
		logger.Info().Int("aligned", aligned).Int("eks_container_findings", len(refs)).
			Msg("guardduty pod alignment: some EKS container findings name a cluster or pod the Kubernetes inventory does not hold; they keep their EKS-keyed id")
	}
}

// movedPods is, per finding, the pod its stored row was moved to from this
// same ARN-keyed resource id.
func movedPods(ctx context.Context, stored podAlignFindings, findings []finding.Finding, refs map[int]guardDutyPodRef) (map[int]string, error) {
	out := map[int]string{}
	if stored == nil {
		return out, nil
	}
	byID := map[string]int{}
	for i := range refs {
		byID[findings[i].ID] = i
	}
	rows, err := stored.ByIDs(ctx, slices.Sorted(maps.Keys(byID)))
	if err != nil {
		return nil, fmt.Errorf("movedPods: %w", err)
	}
	for _, f := range rows {
		i, ok := byID[f.ID]
		if ok && f.ResourceType == "k8s_pod" && f.ResourceID != "" && f.Metadata["guardduty_resource_id"] == findings[i].ResourceID {
			out[i] = f.ResourceID
		}
	}
	return out, nil
}

// joinedPods is, per finding, the pod id the OIDC-issuer join names, and the
// cluster each pod id must be in. A read error or a capped listing joins none.
func joinedPods(ctx context.Context, assets podAlignReader, swept []asset.Asset, refs map[int]guardDutyPodRef) (map[int]string, map[string]string, error) {
	podIDs, clusterOf := map[int]string{}, map[string]string{}
	issuers := map[string]string{} // EKS cluster ARN -> normalized issuer
	for _, a := range swept {
		if a.Type == "eks_cluster" && a.Metadata["oidc_issuer"] != "" {
			issuers[a.ID] = normalizeIssuer(a.Metadata["oidc_issuer"])
		}
	}
	var missing []string
	for _, ref := range refs {
		if _, ok := issuers[ref.clusterARN]; !ok {
			missing = append(missing, ref.clusterARN)
			issuers[ref.clusterARN] = ""
		}
	}
	if len(missing) > 0 {
		stored, err := assets.ByIDs(ctx, missing)
		if err != nil {
			return podIDs, clusterOf, fmt.Errorf("joinedPods: EKS cluster read: %w", err)
		}
		for _, a := range stored {
			if a.Type == "eks_cluster" && a.Metadata["oidc_issuer"] != "" {
				issuers[a.ID] = normalizeIssuer(a.Metadata["oidc_issuer"])
			}
		}
	}
	clusters, err := assets.ListByType(ctx, "k8s_cluster", k8sClusterListLimit)
	if err != nil {
		return podIDs, clusterOf, fmt.Errorf("joinedPods: k8s cluster listing: %w", err)
	}
	if len(clusters) >= k8sClusterListLimit {
		return podIDs, clusterOf, fmt.Errorf("joinedPods: k8s cluster listing reached %d", k8sClusterListLimit)
	}
	byIssuer := map[string]string{} // normalized issuer -> configured name; "" when ambiguous
	for _, c := range clusters {
		iss := normalizeIssuer(c.Metadata["oidc_issuer"])
		if iss == "" || c.Region == "" {
			continue
		}
		if prev, dup := byIssuer[iss]; dup && prev != c.Region {
			byIssuer[iss] = ""
			continue
		}
		byIssuer[iss] = c.Region
	}
	for i, ref := range refs {
		name := byIssuer[issuers[ref.clusterARN]]
		if issuers[ref.clusterARN] == "" || name == "" {
			continue
		}
		id := name + "/pod/" + ref.namespace + "/" + ref.pod
		podIDs[i] = id
		clusterOf[id] = name
	}
	return podIDs, clusterOf, nil
}
