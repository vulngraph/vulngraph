package iac

import (
	"testing"

	"github.com/stretchr/testify/require"

	iacscan "github.com/vulngraph/vulngraph/internal/scanner/iac"
)

const postureManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      hostPID: true
      containers:
        - name: api
          image: api:1.2
          securityContext:
            privileged: true
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
  namespace: prod
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              image: job:1.0
              securityContext:
                privileged: false
                allowPrivilegeEscalation: false
                runAsNonRoot: true
                readOnlyRootFilesystem: true
                capabilities:
                  drop: ["ALL"]
              resources:
                limits: {cpu: "1", memory: 1Gi}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: everything
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: not-a-workload
`

// outcomes runs the live checks over a manifest's declared objects and
// returns, per object key, the checks that fired.
func firedByKey(t *testing.T, files map[string]string) (map[string]map[string]bool, K8sPosture) {
	t.Helper()
	declared := ParseK8sPosture(files)
	fired := map[string]map[string]bool{}
	for _, o := range declared.Objects {
		p := iacscan.EvaluateObjects([]iacscan.Object{{Asset: o.Asset, Key: o.Key, File: o.Path, Line: o.Line}})
		fired[o.Key] = map[string]bool{}
		for _, is := range p.Issues {
			fired[o.Key][is.RuleID] = true
		}
	}
	return fired, declared
}

func TestParseK8sPosture_WorkloadsAndRBACMeetTheLiveChecks(t *testing.T) {
	fired, declared := firedByKey(t, map[string]string{"deploy/app.yaml": postureManifest})
	require.Zero(t, declared.Gaps)
	require.Len(t, declared.Objects, 3, "ConfigMap is not a posture kind")

	api := fired["Deployment/prod/api"]
	require.True(t, api["k8s-privileged-container"])
	require.True(t, api["k8s-host-pid-pod"])

	nightly := fired["CronJob/prod/nightly"]
	require.False(t, nightly["k8s-privileged-container"])
	require.False(t, nightly["k8s-container-allow-privilege-escalation"])
	require.False(t, nightly["k8s-container-runs-as-root"])

	require.True(t, fired["ClusterRole//everything"]["k8s-cluster-role-wildcard-verbs"])

	lines := map[string]int{}
	for _, o := range declared.Objects {
		lines[o.Key] = o.Line
	}
	require.Equal(t, 1, lines["Deployment/prod/api"])
	require.Equal(t, 16, lines["CronJob/prod/nightly"])
}

// A setting another object decides — the ServiceAccount's token automount —
// is unknown on a declared pod, never clean.
func TestParseK8sPosture_ServiceAccountAutomountIsUnknown(t *testing.T) {
	declared := ParseK8sPosture(map[string]string{"a.yaml": postureManifest})
	var api iacscan.Object
	for _, o := range declared.Objects {
		if o.Key == "Deployment/prod/api" {
			api = iacscan.Object{Asset: o.Asset, Key: o.Key}
		}
	}
	p := iacscan.EvaluateObjects([]iacscan.Object{api})
	require.Positive(t, p.Unknown)
	for _, is := range p.Issues {
		require.NotEqual(t, "k8s-automount-sa-token", is.RuleID)
	}
}

// A Helm template, or a workload the API types reject, is a gap in what was
// scanned, not a clean workload.
func TestParseK8sPosture_TemplatesAreGapsNotClean(t *testing.T) {
	declared := ParseK8sPosture(map[string]string{
		"chart/templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  template:\n    spec:\n      hostPID: {{ .Values.hostPID }}\n",
		"chart/values.yaml":           "image: {{ not a manifest }}\n",
		"bad.yaml":                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  replicas: lots\n",
	})
	require.Empty(t, declared.Objects)
	require.Equal(t, 2, declared.Gaps)
}

// A Kustomize directory is rendered, not applied as written: a strategic-merge
// patch there is not a workload, so its documents are gaps, never findings.
func TestParseK8sPosture_KustomizeDirectoryIsAGap(t *testing.T) {
	declared := ParseK8sPosture(map[string]string{
		"overlays/prod/kustomization.yaml": "resources:\n  - ../../base\npatches:\n  - path: patch.yaml\n",
		"overlays/prod/patch.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      hostPID: true\n",
		"deploy/plain.yaml":                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: c:1\n",
	})
	require.Equal(t, 1, declared.Gaps)
	require.Len(t, declared.Objects, 1)
	require.Equal(t, "deploy/plain.yaml", declared.Objects[0].Path)
}
