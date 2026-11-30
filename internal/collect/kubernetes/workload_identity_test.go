package kubernetes

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The cloud identity a pod runs as is declared on its ServiceAccount: EKS IRSA
// by eks.amazonaws.com/role-arn, GKE Workload Identity by
// iam.gke.io/gcp-service-account. A pod's exec_role must resolve through
// spec.serviceAccountName to the ID the cloud collector gives that identity.
func TestCollect_PodExecRoleComesFromItsServiceAccount(t *testing.T) {
	const (
		roleARN = "arn:aws:iam::111122223333:role/api"
		gsa     = "api@proj.iam.gserviceaccount.com"
	)
	pod := func(name, sa string, annotations map[string]string) corev1.Pod {
		return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "app", Annotations: annotations},
			Spec: corev1.PodSpec{ServiceAccountName: sa}}
	}
	sa := func(name string, annotations map[string]string) corev1.ServiceAccount {
		return corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "app", Annotations: annotations}}
	}
	fake := &fakeK8s{
		namespaces: appNamespace(),
		sas: map[string][]corev1.ServiceAccount{"app": {
			sa("gke", map[string]string{"iam.gke.io/gcp-service-account": gsa}),
			sa("eks", map[string]string{"eks.amazonaws.com/role-arn": roleARN}),
			sa("plain", nil),
		}},
		pods: map[string][]corev1.Pod{"app": {
			pod("on-gke", "gke", nil),
			pod("on-eks", "eks", nil),
			pod("on-plain", "plain", nil),
			// Not an annotation GKE reads, on a pod or anywhere else: it must
			// neither become the pod's identity nor hide its ServiceAccount's.
			pod("stray-annotation", "gke", map[string]string{"iam.gke.io/service-account": "other@proj.iam.gserviceaccount.com"}),
			pod("stray-annotation-plain", "plain", map[string]string{"iam.gke.io/service-account": gsa}),
		}},
	}
	res, err := withFakeK8s(fake).Collect(context.Background(), nil)
	require.NoError(t, err)

	execRole := map[string]string{}
	for _, a := range res.Assets {
		if a.Type == "k8s_pod" {
			role, ok := a.Metadata["exec_role"]
			require.Equal(t, role != "", ok, "exec_role is absent, never empty: %s", a.Name)
			execRole[a.Name] = role
		}
	}
	require.Equal(t, map[string]string{
		"on-gke":                 "serviceAccount:" + gsa,
		"on-eks":                 roleARN,
		"on-plain":               "",
		"stray-annotation":       "serviceAccount:" + gsa,
		"stray-annotation-plain": "",
	}, execRole)
}

func TestPodAsset_StrayGKEAnnotationIsNotAnIdentity(t *testing.T) {
	a, _, _ := podAsset(corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "app",
		Annotations: map[string]string{"iam.gke.io/service-account": "api@proj.iam.gserviceaccount.com"}}}, "prod", time.Now())
	require.NotContains(t, a.Metadata, "exec_role")
}
