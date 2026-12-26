package checks

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Every k8s_pod check also runs on a CronJob's template, and nothing else
// widens: the template carries the pod keys, a non-pod check keeps its type.
func TestPodChecksRunOnPodTemplates(t *testing.T) {
	for _, c := range Default().All() {
		types := c.AssetTypes()
		switch c.AssetType {
		case "":
			require.Nil(t, types, c.ID)
		case "k8s_pod":
			require.Equal(t, []string{"k8s_pod", "k8s_cronjob"}, types, c.ID)
		default:
			require.Equal(t, []string{c.AssetType}, types, c.ID)
		}
	}
	require.True(t, k8sPrivilegedContainer.AppliesTo(asset.Asset{Provider: asset.ProviderKubernetes, Type: "k8s_cronjob"}))
	require.False(t, k8sPrivilegedContainer.AppliesTo(asset.Asset{Provider: asset.ProviderKubernetes, Type: "k8s_job"}))
	require.False(t, k8sServiceNodePort.AppliesTo(asset.Asset{Provider: asset.ProviderKubernetes, Type: "k8s_cronjob"}))
}

// A finding on a CronJob template stays on the CronJob: only pod findings roll
// up to an owning workload.
func TestPodTemplateFindingStaysOnTheTemplate(t *testing.T) {
	r := NewRegistry()
	r.Register(k8sPrivilegedContainer)
	cj := asset.Asset{
		ID: "prod/cronjob/billing/backup", Name: "backup", Type: "k8s_cronjob",
		Provider: asset.ProviderKubernetes, Region: "prod",
		Metadata: map[string]string{"namespace": "billing", "phase": "", "privileged": "true"},
	}
	fs := r.Run([]asset.Asset{cj}, time.Now())
	require.Len(t, fs, 1)
	require.Equal(t, cj.ID, fs[0].ResourceID)
	require.Equal(t, "k8s_cronjob", fs[0].ResourceType)

	chk, ok := Default().ByID(k8sPrivilegedContainer.ID)
	require.True(t, ok)
	cj.Metadata["privileged"] = "false"
	require.True(t, chk.Evaluable(cj), "a template's posture is observed, so its silence can close a finding")
}
