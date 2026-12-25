package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A workload controller's walk goes through its pods. What the finding page
// and the reasoner render (Count, ByType, the reachable list) is what the
// pods reach, never the pods, as on the asset page and over MCP.
func TestSummarizeBlast_WorkloadPodsAreNotCounted(t *testing.T) {
	br := asset.BlastRadius{SeedID: "deploy", Via: []string{"pod-1", "pod-2"}, Assets: []asset.Asset{
		{ID: "deploy", Type: "k8s_deployment"},
		{ID: "pod-1", Type: "k8s_pod"}, {ID: "pod-2", Type: "k8s_pod"},
		{ID: "arn:aws:iam::111111111111:role/example", Type: "iam_role"},
	}}
	s := summarizeBlast(br, true, reachRisk{})
	require.Equal(t, 1, s.Count)
	require.Zero(t, s.ByType["k8s_pod"])
	require.Equal(t, 1, s.ByType["iam_role"])
	require.Len(t, reachableAssets(br), 1)
}
