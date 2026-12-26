package kubernetes

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testCronJob() batchv1.CronJob {
	yes := true
	return batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "billing", Labels: map[string]string{"app": "backup"}},
		Spec: batchv1.CronJobSpec{
			Schedule:          "0 3 * * *",
			Suspend:           &yes,
			ConcurrencyPolicy: batchv1.ForbidConcurrent,
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					ServiceAccountName: "backup-sa",
					HostNetwork:        true,
					Containers: []corev1.Container{
						{Name: "dump", Image: "registry.example.com/dump:1.2@" + testDigest,
							SecurityContext: &corev1.SecurityContext{Privileged: &yes}},
						{Name: "upload", Image: "registry.example.com/upload:latest"},
					},
				},
			}}},
		},
	}
}

// A CronJob's template is mapped through the pod mapping, so it carries the
// same posture keys a running pod of it would, plus its schedule.
func TestCronJobAsset_TemplatePostureAndSchedule(t *testing.T) {
	cj := testCronJob()
	sas := map[string]*bool{"backup-sa": nil}
	a, images, edges := cronJobAsset(cj, "prod", time.Now(), sas, true)

	require.Equal(t, "prod/cronjob/billing/backup", a.ID)
	require.Equal(t, "k8s_cronjob", a.Type)
	require.Equal(t, asset.ProviderKubernetes, a.Provider)
	require.Equal(t, map[string]string{"app": "backup"}, a.Tags)

	live, _, _ := podAsset(corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "billing", Name: "backup-1-x"},
		Spec: cj.Spec.JobTemplate.Spec.Template.Spec}, "prod", time.Now())
	for _, k := range []string{"privileged", "host_network", "host_pid", "run_as_root", "allow_priv_escalation",
		"has_resource_limits", "images", "service_account", "namespace"} {
		require.Equal(t, live.Metadata[k], a.Metadata[k], k)
	}
	require.Equal(t, "true", a.Metadata["privileged"])
	require.Equal(t, "true", a.Metadata["host_network"])
	require.Equal(t, "backup-sa", a.Metadata["service_account"])
	require.Equal(t, "", a.Metadata["phase"], "a template is judged as a pod that may be running")
	require.Equal(t, "true", a.Metadata["automount_sa_token"], "resolved from the listed ServiceAccount, like a pod")
	require.Equal(t, "0 3 * * *", a.Metadata["schedule"])
	require.Equal(t, "true", a.Metadata["suspend"])
	require.Equal(t, "Forbid", a.Metadata["concurrency_policy"])
	for _, k := range declaredRuntimeKeys {
		require.NotContains(t, a.Metadata, k)
	}

	byType := map[string][]asset.Edge{}
	for _, e := range edges {
		require.Equal(t, a.ID, e.SrcID)
		require.Equal(t, "k8s_cronjob", e.SrcType)
		byType[e.EdgeType] = append(byType[e.EdgeType], e)
	}
	require.Len(t, byType["runs_in"], 1)
	require.Equal(t, "prod/namespace/billing", byType["runs_in"][0].DstID)
	require.Len(t, byType["executes_as"], 1)
	require.Equal(t, serviceAccountID("prod", "billing", "backup-sa"), byType["executes_as"][0].DstID)
	require.Equal(t, "k8s_service_account", byType["executes_as"][0].DstType)
	require.Len(t, byType["runs_image"], 1, "only the digest-pinned image names a container_image")
	require.Equal(t, "image/"+testDigest, byType["runs_image"][0].DstID)
	require.Len(t, images, 1)
	require.Equal(t, "image/"+testDigest, images[0].ID)
	require.Equal(t, "registry.example.com/dump:1.2", images[0].Metadata["image_ref"])
	require.Equal(t, testDigest, images[0].Metadata["image_id"])
}

// The ServiceAccount edge is emitted only to one the sweep proved exists, and
// the automount setting it decides stays unknown when it was not read.
func TestCronJobAsset_ServiceAccountEdgeNeedsTheListedAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		sas    map[string]*bool
		listed bool
	}{
		"not listed": {nil, false},
		"absent":     {map[string]*bool{"other": nil}, true},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, edges := cronJobAsset(testCronJob(), "prod", time.Now(), tc.sas, tc.listed)
			for _, e := range edges {
				require.NotEqual(t, "executes_as", e.EdgeType)
			}
			if !tc.listed {
				require.NotContains(t, a.Metadata, "automount_sa_token")
			}
		})
	}
}

func cronJobOwnedJob(name, owner string) batchv1.Job {
	yes := true
	return batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "billing",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: owner, Controller: &yes}}}}
}

// A clean sweep emits the CronJob, claims its namespace's listing, and links
// it to the Jobs it created.
func TestCollect_CronJobsAreCollectedAndOwnTheirJobs(t *testing.T) {
	fake := &fakeK8s{
		namespaces: namespaces("billing"),
		sas:        map[string][]corev1.ServiceAccount{"billing": {{ObjectMeta: metav1.ObjectMeta{Name: "backup-sa", Namespace: "billing"}}}},
		cronJobs:   map[string][]batchv1.CronJob{"billing": {testCronJob()}},
		jobs: map[string][]batchv1.Job{"billing": {
			cronJobOwnedJob("backup-29000000", "backup"),
			cronJobOwnedJob("orphan-1", "gone"),
			{ObjectMeta: metav1.ObjectMeta{Name: "manual", Namespace: "billing"}},
		}},
	}
	res, err := withFakeK8s(fake).Collect(context.Background(), nil)
	require.NoError(t, err)
	require.False(t, res.Partial)

	se, ok := completedScope(res, "billing/cronjobs")
	require.True(t, ok)
	require.Equal(t, []string{"k8s_cronjob"}, se.Types)
	require.Equal(t, 1, se.Count)

	var cronJobs, images int
	for _, a := range res.Assets {
		switch a.Type {
		case "k8s_cronjob":
			cronJobs++
		case "container_image":
			images++
		}
	}
	require.Equal(t, 1, cronJobs)
	require.Equal(t, 1, images)

	var controls []asset.Edge
	var executesAs bool
	for _, e := range res.Edges {
		switch {
		case e.EdgeType == "controls":
			controls = append(controls, e)
		case e.EdgeType == "executes_as" && e.SrcType == "k8s_cronjob":
			executesAs = true
		}
	}
	require.True(t, executesAs)
	require.Len(t, controls, 1, "only a Job whose controller is a listed CronJob is linked")
	require.Equal(t, "prod/cronjob/billing/backup", controls[0].SrcID)
	require.Equal(t, "prod/job/billing/backup-29000000", controls[0].DstID)
	require.Equal(t, "k8s_job", controls[0].DstType)
}

// A CronJob list that failed, or was refused, retires nothing: the sweep is
// partial, the namespace is not claimed, and no Job is linked to a CronJob
// the sweep did not read. Everything else is still collected.
func TestCollect_CronJobListFailureIsPartial(t *testing.T) {
	for name, listErr := range map[string]error{
		"transient": errors.New("dial tcp: i/o timeout"),
		"forbidden": forbiddenCronJobs(),
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeK8s{
				namespaces: namespaces("billing"),
				cronJobErr: listErr,
				jobs:       map[string][]batchv1.Job{"billing": {cronJobOwnedJob("backup-29000000", "backup")}},
			}
			res, err := withFakeK8s(fake).Collect(context.Background(), nil)
			require.NoError(t, err, "a CronJob list error must not fail the sync")
			require.True(t, res.Partial)
			_, ok := completedScope(res, "billing/cronjobs")
			require.False(t, ok)
			_, ok = completedScope(res, "billing/jobs")
			require.True(t, ok, "the sibling Job listing is still claimed")
			for _, e := range res.Edges {
				require.NotEqual(t, "controls", e.EdgeType)
			}
		})
	}
}

func forbiddenCronJobs() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "cronjobs"}, "", errors.New("nope"))
}

// Remote EKS: a 403 on CronJobs makes the sweep partial with the refused
// resource named, and keeps every other claim.
func TestEKSCronJobForbiddenIsPartial(t *testing.T) {
	ca := newTestCA(t)
	api := &fakeAPIServer{issuer: testEKSIssuer, status: map[string]int{
		"/apis/batch/v1/namespaces/app/cronjobs": http.StatusForbidden,
	}}
	real, err := openTestEKS(t, newFakeControlPlane(ca), startEKS(t, ca, api))
	require.NoError(t, err)
	res, err := remoteCollector(real).Collect(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Len(t, res.PartialReasons, 1)
	require.Contains(t, res.PartialReasons[0], "does not grant list on cronjobs.batch")
	_, ok := completedScope(res, "app/cronjobs")
	require.False(t, ok)
	_, ok = completedScope(res, "kube-system/cronjobs")
	require.True(t, ok, "a namespace whose CronJobs were read is still claimed")
}
