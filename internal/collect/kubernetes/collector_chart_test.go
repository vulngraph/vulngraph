package kubernetes

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The chart's opt-in collector ClusterRole (kubernetesRBAC.collectorRead), and
// the standalone manifest an eks-mode connector's access entry is bound to,
// grant list on every resource realK8s and the cert-manager read list, and
// nothing a read-only inventory does not need. A resource read here but
// missing from the grant fails the sync with Forbidden on a fresh install, or
// (remote) leaves it partial.
func TestCollectorChartRBACMatchesReads(t *testing.T) {
	for _, path := range []string{
		"../../../deploy/helm-chart/graph/templates/kubernetes-collector-rbac.yaml",
		"../../../" + eksRemoteRBAC,
	} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		tpl := string(raw)

		for _, rule := range []string{
			`apiGroups: [""]`,
			`resources: ["namespaces", "pods", "services", "serviceaccounts", "configmaps"]`,
			`apiGroups: ["apps"]`,
			`resources: ["deployments", "statefulsets", "daemonsets"]`,
			`apiGroups: ["batch"]`,
			`resources: ["jobs", "cronjobs"]`,
			`apiGroups: ["rbac.authorization.k8s.io"]`,
			`resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]`,
			`apiGroups: ["networking.k8s.io"]`,
			`resources: ["ingresses", "networkpolicies"]`,
			`apiGroups: ["` + certGVR.Group + `"]`,
			`resources: ["` + certGVR.Resource + `"]`,
			`nonResourceURLs: ["` + openIDConfigurationPath + `"]`,
		} {
			require.Contains(t, tpl, rule, path)
		}
		require.NotContains(t, tpl, "secrets", "the collector never reads Secrets")
		require.NotContains(t, tpl, `"*"`)
		for _, verb := range []string{"watch", "create", "update", "patch", "delete"} {
			require.NotContains(t, tpl, `"`+verb+`"`)
		}
	}
}

// The remote manifest also carries the policy-engine reads the chart grants
// separately, word for word, since a remote sweep makes a refused one partial.
func TestRemoteRBACIncludesPolicyEngineReads(t *testing.T) {
	chart, err := os.ReadFile("../../../deploy/helm-chart/graph/templates/policy-engine-rbac.yaml")
	require.NoError(t, err)
	remote, err := os.ReadFile("../../../" + eksRemoteRBAC)
	require.NoError(t, err)
	_, rules, ok := strings.Cut(string(chart), "rules:\n")
	require.True(t, ok)
	rules, _, ok = strings.Cut(rules, "---\n")
	require.True(t, ok)
	require.Contains(t, string(remote), rules, "policy-engine rules copied verbatim")
}
