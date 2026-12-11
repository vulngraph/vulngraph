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

// alignGuardDutyPods rewrites, in place, each GuardDuty EKS container finding
// whose cluster the Kubernetes connector also collects onto the live pod
// asset there: ResourceType k8s_pod, ResourceID <cluster>/pod/<ns>/<pod>. The
// finding id is unchanged, so its history is kept. The original resource id
// and the container name go to metadata.
//
// Every step must be exact or the finding keeps its ARN-keyed id: the EKS
// cluster must state an issuer (this sweep's assets, else the stored asset),
// exactly one k8s_cluster must state the same issuer, and the pod must be in
// the inventory at that id, of type k8s_pod, in that cluster and live. A read
// error aligns nothing: the finding is stored as before, unjoined, which the
// next sweep repairs.
func alignGuardDutyPods(ctx context.Context, assets podAlignReader, swept []asset.Asset, findings []finding.Finding) {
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
			logger.Warn().Err(err).Msg("guardduty pod alignment: EKS cluster read failed; findings keep their EKS-keyed id")
			return
		}
		for _, a := range stored {
			if a.Type == "eks_cluster" && a.Metadata["oidc_issuer"] != "" {
				issuers[a.ID] = normalizeIssuer(a.Metadata["oidc_issuer"])
			}
		}
	}
	clusters, err := assets.ListByType(ctx, "k8s_cluster", k8sClusterListLimit)
	if err != nil || len(clusters) >= k8sClusterListLimit {
		logger.Warn().Err(err).Int("clusters", len(clusters)).
			Msg("guardduty pod alignment: Kubernetes cluster listing failed or capped; findings keep their EKS-keyed id")
		return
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

	podIDs := map[int]string{}
	clusterOf := map[string]string{}
	var want []string
	for i, ref := range refs {
		name := byIssuer[issuers[ref.clusterARN]]
		if issuers[ref.clusterARN] == "" || name == "" {
			continue
		}
		id := name + "/pod/" + ref.namespace + "/" + ref.pod
		podIDs[i] = id
		clusterOf[id] = name
		want = append(want, id)
	}
	if len(want) == 0 {
		return
	}
	pods, err := assets.ByIDs(ctx, want)
	if err != nil {
		logger.Warn().Err(err).Msg("guardduty pod alignment: pod read failed; findings keep their EKS-keyed id")
		return
	}
	live, err := assets.LiveIDs(ctx, want)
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
		found[p.ID] = p
	}
	aligned := 0
	for i, id := range podIDs {
		p, ok := found[id]
		if !ok || p.Type != "k8s_pod" || !isLive[id] || p.Region != clusterOf[id] {
			continue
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
