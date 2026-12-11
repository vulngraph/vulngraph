package kubernetes

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A declared pod carries what its template decides, in the live encoding,
// and none of what only a running pod has.
func TestDeclaredPod_TemplateSettingsWithoutRuntimeFacts(t *testing.T) {
	yes := true
	tmpl := corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
		Spec: corev1.PodSpec{
			HostPID:    true,
			Containers: []corev1.Container{{Name: "api", Image: "api:latest", SecurityContext: &corev1.SecurityContext{Privileged: &yes}}},
		},
	}
	a := DeclaredPod("prod", "api", tmpl, "Deployment", "api")

	live, _, _ := podAsset(corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api", Labels: tmpl.Labels, UID: "u"}, Spec: tmpl.Spec}, "c", time.Now())
	require.Equal(t, "k8s_pod", a.Type)
	require.Equal(t, live.Metadata["privileged"], a.Metadata["privileged"])
	require.Equal(t, "true", a.Metadata["host_pid"])
	require.Equal(t, live.Metadata["run_as_root"], a.Metadata["run_as_root"])
	require.Equal(t, "", a.Metadata["phase"], "a declared pod is evaluated as one that may be running")
	require.Equal(t, "Deployment", a.Metadata["owner_kind"])
	for _, k := range []string{"pod_uid", "node", "pod_created_at", "image_ids", "automount_sa_token"} {
		require.NotContains(t, a.Metadata, k)
	}
	require.Empty(t, a.ID)

	noNS := DeclaredPod("", "api", tmpl, "", "")
	require.NotContains(t, noNS.Metadata, "namespace", "the apply decides the namespace")
}

// A binding is graded by the declared role it references; any other
// reference is unresolved rather than clean.
func TestDeclaredRoleBinding_GradedByDeclaredRole(t *testing.T) {
	role := DeclaredRole(rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "reader"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}},
	})
	require.Equal(t, "true", role.Metadata["dangerous_perms"])

	bound := DeclaredRoleBinding(rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "b"},
		RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "reader"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "default"}},
	}, []asset.Asset{role})
	require.Equal(t, "true", bound.Metadata["role_ref_resolved"])
	require.Equal(t, "true", bound.Metadata["dangerous_perms"])

	other := DeclaredRoleBinding(rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "c"},
		RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "elsewhere"},
	}, []asset.Asset{role})
	require.Equal(t, "false", other.Metadata["role_ref_resolved"])
	require.NotContains(t, other.Metadata, "dangerous_perms")
}
