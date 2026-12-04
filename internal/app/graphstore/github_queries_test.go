package graphstore

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// Execute the UI's actual snippets as well as the named API queries. Labels,
// direction and returned edge objects must survive the production COPY loader.
func TestGitHubInvestigationsReturnExactPaths(t *testing.T) {
	svc, err := Open("", 128, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets := []asset.Asset{}
	for typ, ids := range map[string][]string{
		"github_repo":               {"source", "target", "unrelated"},
		"github_app":                {"app", "suspended-app"},
		"github_app_installation":   {"install", "suspended-install"},
		"github_app_grant":          {"grant", "suspended-grant"},
		"github_workflow":           {"workflow"},
		"github_app_token_scope":    {"broad", "narrow", "unknown"},
		"github_workflow_reference": {"reference"},
		"iam_role":                  {"role", "admin"},
		"secretsmanager_secret":     {"secret"},
		"ecs_service":               {"service"},
	} {
		for _, id := range ids {
			assets = append(assets, asset.Asset{ID: id, Name: id, Type: typ})
		}
	}
	edge := func(src, srcType, dst, dstType, kind string) asset.Edge {
		e := pathEdge(src, srcType, dst, dstType, kind)
		e.Properties = map[string]string{"evidence": "potential_path", "coverage": "unknown", "execution": "unverified", "permissions": `{"contents":"read"}`, "condition": "conditional", "scope": "installation"}
		return e
	}
	edges := []asset.Edge{
		edge("app", "github_app", "install", "github_app_installation", "github_app_installation"),
		edge("install", "github_app_installation", "grant", "github_app_grant", "github_installation_grant"),
		edge("grant", "github_app_grant", "source", "github_repo", "github_grant_repository"),
		edge("grant", "github_app_grant", "target", "github_repo", "github_grant_repository"),
		edge("suspended-app", "github_app", "suspended-install", "github_app_installation", "github_app_installation"),
		edge("suspended-install", "github_app_installation", "suspended-grant", "github_app_grant", "github_installation_grant"),
		edge("source", "github_repo", "workflow", "github_workflow", "github_workflow"),
		edge("workflow", "github_workflow", "broad", "github_app_token_scope", "github_workflow_token"),
		edge("workflow", "github_workflow", "narrow", "github_app_token_scope", "github_workflow_token"),
		edge("workflow", "github_workflow", "unknown", "github_app_token_scope", "github_workflow_token"),
		edge("broad", "github_app_token_scope", "grant", "github_app_grant", "github_token_grant"),
		edge("narrow", "github_app_token_scope", "source", "github_repo", "github_token_repository"),
		edge("workflow", "github_workflow", "reference", "github_workflow_reference", "github_workflow_call"),
		edge("workflow", "github_workflow", "role", "iam_role", "federated_access"),
		edge("role", "iam_role", "admin", "iam_role", "can_assume"),
		edge("role", "iam_role", "secret", "secretsmanager_secret", "accesses_secret"),
		edge("target", "github_repo", "service", "ecs_service", "deploys_to"),
		edge("service", "ecs_service", "role", "iam_role", "executes_as"),
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))
	for _, tc := range []struct {
		name  string
		nodes []string
		edges int
	}{
		{"github_app_repositories", []string{"app", "install", "grant", "source", "target"}, 4},
		{"github_token_cross_repository", []string{"source", "workflow", "broad", "grant", "target"}, 4},
		{"github_token_selected_repositories", []string{"source", "workflow", "narrow"}, 3},
		{"github_workflow_cloud_escalation", []string{"source", "workflow", "role", "admin"}, 3},
		{"github_workflow_cloud_secrets", []string{"source", "workflow", "role", "secret"}, 3},
		{"github_token_deployed_service", []string{"source", "workflow", "broad", "grant", "target", "service", "role"}, 6},
		{"github_reusable_workflows", []string{"source", "workflow", "reference"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ui := uiCypherExample(t, strings.ReplaceAll(tc.name, "_", "-"))
			var named string
			for _, q := range NamedQueries {
				if q.Name == tc.name {
					named = q.Query
				}
			}
			require.Equal(t, strings.TrimSpace(named), ui)
			for _, raw := range []bool{false, true} {
				var result explore.Result
				var err error
				if raw {
					result, err = svc.RunCypherBudget(t.Context(), ui, DefaultBudget)
				} else {
					result, err = svc.RunNamedQuery(t.Context(), tc.name, nil)
				}
				require.NoError(t, err)
				require.False(t, result.Truncated)
				ids := make([]string, 0, len(result.Nodes))
				for _, n := range result.Nodes {
					ids = append(ids, n.ID)
				}
				require.ElementsMatch(t, tc.nodes, ids)
				require.Len(t, result.Edges, tc.edges)
			}
		})
	}
	result, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, "github-token-evidence"), DefaultBudget)
	require.NoError(t, err)
	require.Len(t, result.Rows, 3)
	for _, row := range result.Rows {
		require.Equal(t, "unknown", row["coverage"])
		require.Equal(t, "unverified", row["execution"])
		require.Equal(t, "conditional", row["condition"])
		if row["token"] == "unknown" {
			require.Equal(t, "unresolved", row["target"])
			require.Equal(t, "unknown", row["permissions"])
		} else {
			require.Equal(t, `{"contents":"read"}`, row["permissions"])
		}
	}
}

func uiCypherExample(t *testing.T, id string) string {
	t.Helper()
	source, err := os.ReadFile("../../../frontend/src/lib/queryLibrary.ts")
	require.NoError(t, err)
	pattern := "(?s)id: " + regexp.QuoteMeta(`"`+id+`"`) + ",.*?cypher: " + "`([^`]+)`"
	match := regexp.MustCompile(pattern).FindStringSubmatch(string(source))
	require.Len(t, match, 2, id)
	return strings.TrimSpace(match[1])
}
