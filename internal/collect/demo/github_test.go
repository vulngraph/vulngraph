package demo_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/collect/demo"
)

func TestGitHubDemoSeparatesTokenScopeFromKeyAndExecution(t *testing.T) {
	res, err := demo.New().Collect(t.Context(), nil)
	require.NoError(t, err)
	checks := map[string]string{
		"github-app-public-input-private-access": "demo:github:token:installation:v1",
		"github-app-key-untrusted-job":           "demo:github:token:current-repo:v1",
		"github-workflow-public-input-cloud-aws": "demo:github:workflow:community-review:v1",
	}
	require.Len(t, res.Findings, len(checks))
	for _, a := range res.Assets {
		if a.Type == "github_repo" {
			require.NotEmpty(t, a.Metadata["is_fork"], "demo github_repo %s must set is_fork like the real GitHub collector", a.ID)
			require.NotEmpty(t, a.Metadata["visibility"], "demo github_repo %s must set visibility", a.ID)
		}
	}
	for _, f := range res.Findings {
		require.Equal(t, checks[f.CheckID], f.ResourceID)
		require.Equal(t, "true", f.Metadata["demo"])
		require.Equal(t, "unverified", f.Metadata["execution"])
		require.Equal(t, "potential_path", f.Metadata["evidence"])
		require.Contains(t, f.Description, "synthetic sample finding")
	}
	g := correlate.NewGraph(res.Assets)
	var ci correlate.CIAccess
	edges := append(res.Edges, ci.Correlate(g)...)
	edges = append(edges, (correlate.SecretAccess{}).Correlate(g)...)
	edges = append(edges, (correlate.DeploysTo{}).Correlate(g)...)
	edges = append(edges, (correlate.ExecutesAs{}).Correlate(g)...)
	have := map[string]bool{}
	for _, e := range edges {
		have[e.SrcID+"|"+e.EdgeType+"|"+e.DstID] = true
		if e.EdgeType == "github_workflow_call" {
			require.Equal(t, "conditional", e.Properties["condition"])
		}
		if e.SrcID == "demo:github:token:current-repo:v1" {
			require.Equal(t, "github_token_repository", e.EdgeType)
			require.Equal(t, "acme-corp/community-tools", e.DstID)
		}
		if e.EdgeType == "federated_access" && e.SrcType == "github_workflow" {
			require.Equal(t, "declaration", e.Properties["evidence"])
			require.Equal(t, "unverified", e.Properties["execution"])
		}
	}
	for _, path := range []string{
		"demo:github:token:installation:v1|github_token_grant|demo:github:grant:release-bot:v1",
		"demo:github:grant:release-bot:v1|github_grant_repository|acme-corp/ai-gateway",
		"demo:github:workflow:community-review:v1|federated_access|" + webRole,
		webRole + "|accesses_secret|arn:aws:secretsmanager:us-east-1:demo-acme:secret:prod/orders-db-AbCdEf",
		"acme-corp/ai-gateway|deploys_to|" + gateway,
		gateway + "|executes_as|arn:aws:iam::demo-acme:role/acme-ai-gateway-task",
	} {
		require.True(t, have[path], path)
	}
}
