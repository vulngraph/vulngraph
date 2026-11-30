//go:build integration

package kubernetes

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestMixedHelmInventory(t *testing.T) {
	dir := os.Getenv("PERF_MIXED_INPUT_DIR")
	if dir == "" {
		t.Skip("requires mixed fixture output directory and Helm")
	}
	var result collect.Result
	for _, release := range []struct{ name, value string }{{"privileged", "true"}, {"restricted", "false"}} {
		raw, err := exec.CommandContext(t.Context(), "helm", "template", release.name, "testdata/mixed-chart", "--namespace", "payments", "--set", "privileged="+release.value).Output()
		require.NoError(t, err)
		var pod corev1.Pod
		require.NoError(t, yaml.UnmarshalStrict(raw, &pod))
		require.Equal(t, release.name, pod.Name)
		pod.Status.Phase = corev1.PodRunning // Live API state simulated after template rendering.
		a, children, edges := podAsset(pod, "mixed", time.Now().UTC())
		result.Assets = append(result.Assets, a)
		result.Assets = append(result.Assets, children...)
		result.Edges = append(result.Edges, edges...)
	}
	data, err := json.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kubernetes.json"), data, 0600))
}
