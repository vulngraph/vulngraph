package kubernetes

import (
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// declared.go maps objects read from a repository's manifests, not from a
// cluster, through the same pure mappings the collector uses, so a manifest is
// judged by the same checks on the same metadata as the running object. Only
// what a manifest decides is kept: runtime facts (the node, the UID, the
// creation time, the resolved image digests) do not exist yet, and settings
// another object decides (the ServiceAccount's token automount, the
// namespace's Pod Security level) stay absent, so a check reading them is
// unknown rather than clean.

// declaredRuntimeKeys are the pod metadata keys only a running pod has.
var declaredRuntimeKeys = []string{"pod_uid", "node", "pod_created_at", "image_ids"}

// DeclaredPod returns the k8s_pod asset a pod template declares. ownerKind and
// ownerName name the workload that owns the template ("" for a bare Pod). The
// phase is empty, which checks treat as a pod that may be running: a declared
// pod is evaluated as a live one.
func DeclaredPod(namespace, name string, tmpl corev1.PodTemplateSpec, ownerKind, ownerName string) asset.Asset {
	pod := corev1.Pod{ObjectMeta: tmpl.ObjectMeta, Spec: tmpl.Spec}
	pod.Namespace, pod.Name = namespace, name
	a, _, _ := podAsset(pod, "", time.Time{})
	for _, k := range declaredRuntimeKeys {
		delete(a.Metadata, k)
	}
	a.Metadata["phase"] = ""
	if namespace == "" {
		// Applied into whatever namespace the apply names: not known here.
		delete(a.Metadata, "namespace")
	}
	if ownerKind != "" {
		a.Metadata["owner_kind"], a.Metadata["owner_name"] = ownerKind, ownerName
	}
	a.ID, a.Region, a.DiscoveredAt, a.LastSeen = "", "", time.Time{}, time.Time{}
	return a
}

// DeclaredRole returns the k8s_role asset a Role manifest declares.
func DeclaredRole(role rbacv1.Role) asset.Asset {
	return declaredAsset(roleAsset(role, "", time.Time{}))
}

// DeclaredClusterRole returns the k8s_cluster_role asset a ClusterRole
// manifest declares.
func DeclaredClusterRole(cr rbacv1.ClusterRole) asset.Asset {
	return declaredAsset(clusterRoleAsset(cr, "", time.Time{}))
}

// DeclaredRoleBinding returns the k8s_role_binding asset a RoleBinding
// manifest declares. A binding inherits the grade of the role it references;
// roles holds the roles declared alongside it, and a reference to any other
// role is unresolved (role_ref_resolved=false), never clean. The platform
// tables are the upstream distribution's.
func DeclaredRoleBinding(rb rbacv1.RoleBinding, roles []asset.Asset) asset.Asset {
	a, _ := roleBindingAsset(rb, "", time.Time{}, declaredGrades(roles), saInventory{}, platformEnv{})
	return declaredAsset(a)
}

// DeclaredClusterRoleBinding is DeclaredRoleBinding for a ClusterRoleBinding.
func DeclaredClusterRoleBinding(crb rbacv1.ClusterRoleBinding, roles []asset.Asset) asset.Asset {
	a, _ := clusterRoleBindingAsset(crb, "", time.Time{}, declaredGrades(roles), saInventory{}, platformEnv{})
	return declaredAsset(a)
}

// declaredGrades indexes declared roles by the asset ID the binding mappings
// reference, which embeds the (empty) cluster name.
func declaredGrades(roles []asset.Asset) roleGrades {
	grades := roleGrades{}
	for _, r := range roles {
		switch r.Type {
		case "k8s_cluster_role":
			grades["/clusterrole/"+r.Name] = r
		case "k8s_role":
			grades["/namespace/"+r.Metadata["namespace"]+"/role/"+r.Name] = r
		}
	}
	return grades
}

func declaredAsset(a asset.Asset) asset.Asset {
	a.ID, a.Region, a.DiscoveredAt, a.LastSeen = "", "", time.Time{}, time.Time{}
	if ns, ok := a.Metadata["namespace"]; ok && ns == "" {
		delete(a.Metadata, "namespace")
	}
	return a
}
