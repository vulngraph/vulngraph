package kubernetes

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// This file maps the Kubernetes workload controller kinds — Deployment,
// StatefulSet, DaemonSet, Job, CronJob — to asset.Asset. All share one ID scheme,
// "<cluster>/<lowercase kind>/<namespace>/<name>", which is NOT incidental:
// checks.go's workloadAggregator builds the same string from a pod's
// owner_kind/owner_name metadata to re-address an aggregated per-pod finding
// at its owning workload. Changing this scheme for one kind without changing
// the other breaks that resolution silently (findings with no matching asset).

func deploymentAsset(dep appsv1.Deployment, cluster string, now time.Time) asset.Asset {
	return asset.Asset{
		ID:       fmt.Sprintf("%s/deployment/%s/%s", cluster, dep.Namespace, dep.Name),
		Name:     dep.Name,
		Type:     "k8s_deployment",
		Provider: asset.ProviderKubernetes,
		Region:   cluster,
		Tags:     dep.Labels,
		Metadata: map[string]string{
			"namespace":          dep.Namespace,
			"replicas":           fmt.Sprintf("%d", derefInt32(dep.Spec.Replicas)),
			"available_replicas": fmt.Sprintf("%d", dep.Status.AvailableReplicas),
		},
		DiscoveredAt: now, LastSeen: now,
	}
}

// statefulSetAsset maps a StatefulSet the same way deploymentAsset maps a
// Deployment: ID scheme "<cluster>/statefulset/<ns>/<name>" matches the
// workloadAggregator's ownerID (checks.go) so per-pod findings on
// StatefulSet-owned pods resolve to this asset.
func statefulSetAsset(sts appsv1.StatefulSet, cluster string, now time.Time) asset.Asset {
	return asset.Asset{
		ID:       fmt.Sprintf("%s/statefulset/%s/%s", cluster, sts.Namespace, sts.Name),
		Name:     sts.Name,
		Type:     "k8s_statefulset",
		Provider: asset.ProviderKubernetes,
		Region:   cluster,
		Tags:     sts.Labels,
		Metadata: map[string]string{
			"namespace":          sts.Namespace,
			"replicas":           fmt.Sprintf("%d", derefInt32(sts.Spec.Replicas)),
			"available_replicas": fmt.Sprintf("%d", sts.Status.AvailableReplicas),
		},
		DiscoveredAt: now, LastSeen: now,
	}
}

// daemonSetAsset maps a DaemonSet; ID scheme mirrors statefulSetAsset/
// deploymentAsset. DaemonSets have no desired replica count (one pod per
// eligible node) so DesiredNumberScheduled/NumberAvailable are used instead.
func daemonSetAsset(ds appsv1.DaemonSet, cluster string, now time.Time) asset.Asset {
	return asset.Asset{
		ID:       fmt.Sprintf("%s/daemonset/%s/%s", cluster, ds.Namespace, ds.Name),
		Name:     ds.Name,
		Type:     "k8s_daemonset",
		Provider: asset.ProviderKubernetes,
		Region:   cluster,
		Tags:     ds.Labels,
		Metadata: map[string]string{
			"namespace":          ds.Namespace,
			"desired_scheduled":  fmt.Sprintf("%d", ds.Status.DesiredNumberScheduled),
			"available_replicas": fmt.Sprintf("%d", ds.Status.NumberAvailable),
		},
		DiscoveredAt: now, LastSeen: now,
	}
}

// jobAsset maps a Job; ID scheme mirrors statefulSetAsset/deploymentAsset.
// Jobs run to completion rather than maintaining replicas, so status is
// captured via active/succeeded/failed pod counts instead of "available".
func jobAsset(job batchv1.Job, cluster string, now time.Time) asset.Asset {
	return asset.Asset{
		ID:       fmt.Sprintf("%s/job/%s/%s", cluster, job.Namespace, job.Name),
		Name:     job.Name,
		Type:     "k8s_job",
		Provider: asset.ProviderKubernetes,
		Region:   cluster,
		Tags:     job.Labels,
		Metadata: map[string]string{
			"namespace": job.Namespace,
			"active":    fmt.Sprintf("%d", job.Status.Active),
			"succeeded": fmt.Sprintf("%d", job.Status.Succeeded),
			"failed":    fmt.Sprintf("%d", job.Status.Failed),
		},
		DiscoveredAt: now, LastSeen: now,
	}
}

// cronJobAsset maps a CronJob; ID scheme mirrors jobAsset. Its pods exist only
// while a run is in flight, so the job template is the standing record of what
// it runs: the template goes through the pod mapping (templateMetadata), which
// gives the asset the security-context keys every k8s_pod check reads
// (checks.podTemplateTypes), and the edges a running pod gets that the spec
// alone decides. Those are its namespace; its ServiceAccount, only when the
// namespace's ServiceAccounts were listed and it is among them (saAutomount
// holds every listed one); and each image the template pins by digest. A tag
// names no digest, so a tag-only image has no container_image to point at and
// stays in the images key only.
func cronJobAsset(cj batchv1.CronJob, cluster string, now time.Time, saAutomount map[string]*bool, saListed bool) (asset.Asset, []asset.Asset, []asset.Edge) {
	id := cronJobID(cluster, cj.Namespace, cj.Name)
	tmpl := cj.Spec.JobTemplate.Spec.Template
	meta := templateMetadata(cj.Namespace, cj.Name, tmpl)
	resolveAutomount(meta, saAutomount, saListed)
	meta["schedule"] = cj.Spec.Schedule
	meta["suspend"] = strconv.FormatBool(cj.Spec.Suspend != nil && *cj.Spec.Suspend)
	meta["concurrency_policy"] = string(cj.Spec.ConcurrencyPolicy)
	if cj.Spec.TimeZone != nil {
		meta["time_zone"] = *cj.Spec.TimeZone
	}
	a := asset.Asset{
		ID:           id,
		Name:         cj.Name,
		Type:         "k8s_cronjob",
		Provider:     asset.ProviderKubernetes,
		Region:       cluster,
		Tags:         cj.Labels,
		Metadata:     meta,
		DiscoveredAt: now, LastSeen: now,
	}
	edges := []asset.Edge{{
		SrcID: id, SrcType: "k8s_cronjob",
		DstID:    fmt.Sprintf("%s/namespace/%s", cluster, cj.Namespace),
		DstType:  "k8s_namespace",
		EdgeType: "runs_in",
	}}
	sa := tmpl.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	if _, ok := saAutomount[sa]; ok && saListed {
		edges = append(edges, asset.Edge{
			SrcID: id, SrcType: "k8s_cronjob",
			DstID: serviceAccountID(cluster, cj.Namespace, sa), DstType: "k8s_service_account",
			EdgeType:   "executes_as",
			Properties: map[string]string{"via": "pod_template"},
		})
	}
	var images []asset.Asset
	for _, c := range podContainers(corev1.Pod{Spec: tmpl.Spec}) {
		at := strings.LastIndex(c.Image, "@")
		if at < 0 || imageDigest(c.Image[at+1:]) == "" {
			continue
		}
		img, edge := runsImage(id, "k8s_cronjob", c.Image[at+1:], c.Image[:at], cluster, now)
		images = append(images, img)
		edges = append(edges, edge)
	}
	return a, images, edges
}

// cronJobControls returns the controls edge from the CronJob that created job,
// named by the job's controller ownerReference, when that CronJob is in listed
// (the namespace's CronJobs read this sweep). A Job with no such owner, or one
// whose owner was not read, gets none.
func cronJobControls(job batchv1.Job, cluster string, listed map[string]bool) (asset.Edge, bool) {
	ref := metav1.GetControllerOf(&job)
	if ref == nil || ref.Kind != "CronJob" || !strings.HasPrefix(ref.APIVersion, "batch/") || !listed[ref.Name] {
		return asset.Edge{}, false
	}
	return asset.Edge{
		SrcID: cronJobID(cluster, job.Namespace, ref.Name), SrcType: "k8s_cronjob",
		DstID:    fmt.Sprintf("%s/job/%s/%s", cluster, job.Namespace, job.Name),
		DstType:  "k8s_job",
		EdgeType: "controls",
	}, true
}

func cronJobID(cluster, namespace, name string) string {
	return fmt.Sprintf("%s/cronjob/%s/%s", cluster, namespace, name)
}

func derefInt32(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}
