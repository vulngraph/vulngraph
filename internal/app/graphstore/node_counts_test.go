package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// get_graph_stats and GET /api/graph/stats report assets, roles and repos
// beside node_count. The internet and wildcard-secret sentinels are Asset
// nodes the load seeds, not inventory, so the parts must add up to the loaded
// assets without them.
func TestNodeCountsLeaveOutSeededSentinels(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets := []asset.Asset{
		{ID: "i-1", Name: "web", Type: "ec2_instance", RiskScore: 50},
		{ID: "role-1", Name: "app", Type: "iam_role"},
		{ID: "org/app", Name: "app", Type: "github_repo"},
	}
	edges := []asset.Edge{
		pathEdge("i-1", "ec2_instance", InternetNodeID, "internet", "exposed_to_internet"),
		pathEdge("i-1", "ec2_instance", "role-1", "iam_role", "executes_as"),
		pathEdge("role-1", "iam_role", secretWildcardID, secretWildcardType, "accesses_secret"),
		pathEdge("org/app", "github_repo", "role-1", "iam_role", "federated_access"),
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))

	nAssets, roles, repos, err := svc.NodeCounts(t.Context())
	require.NoError(t, err)
	require.Equal(t, []int64{1, 1, 1}, []int64{nAssets, roles, repos})
	require.Equal(t, svc.NodeCount(), nAssets+roles+repos, "the parts add up to the loaded node count")
}
