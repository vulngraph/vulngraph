package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// repos-ci-assumes-roles lists the roles a repository's CI declares. A
// declaration its role's trust policy also admits is one merged edge whose
// provenance names both (correlate.mergeDuplicate), so the query must match
// every provenance that starts with the workflow, not only the bare one.
func TestReposCIAssumesRolesMatchesMergedWorkflowProvenance(t *testing.T) {
	svc, err := Open(128, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	var assets []asset.Asset
	for _, id := range []string{"declared", "verified", "merged", "merged-live", "trust-only"} {
		assets = append(assets, asset.Asset{ID: id, Name: id, Type: "github_repo"}, asset.Asset{ID: "role-" + id, Name: "role-" + id, Type: "iam_role"})
	}
	provenance := map[string]string{
		"declared": "gh_workflow", "verified": "gh_workflow+live", "merged": "gh_workflow+trust_policy",
		"merged-live": "gh_workflow+live+trust_policy", "trust-only": "trust_policy",
	}
	var edges []asset.Edge
	for repo, p := range provenance {
		e := pathEdge(repo, "github_repo", "role-"+repo, "iam_role", "federated_access")
		e.Properties = map[string]string{"provenance": p}
		edges = append(edges, e)
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))

	result, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, "repos-ci-assumes-roles"), DefaultBudget)
	require.NoError(t, err)
	got := map[string]any{}
	for _, row := range result.Rows {
		got[row["repo"].(string)] = row["source"]
	}
	require.Equal(t, map[string]any{
		"declared": "gh_workflow", "verified": "gh_workflow+live", "merged": "gh_workflow+trust_policy",
		"merged-live": "gh_workflow+live+trust_policy",
	}, got)
}
