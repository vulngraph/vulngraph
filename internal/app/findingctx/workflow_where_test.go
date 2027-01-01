package findingctx

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestPublicWorkflowExposure(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{Finding: finding.Finding{ResourceID: "workflow", ResourceType: "github_workflow", Metadata: map[string]string{"source_visibility": "public"}}}}
	got := exposureLine(fc, WhereKindGitHub, false)
	require.Equal(t, WhereKnown, got.State)
	require.Equal(t, "public repository: workflows triggered by pull requests or issues can receive untrusted input", got.Text)
	fc.Finding.ResourceType = "github_app_token_scope"
	require.Equal(t, WhereKnown, exposureLine(fc, WhereKindGitHub, false).State)
}

func TestWorkflowOwnerLinkUsesParent(t *testing.T) {
	svc := &Service{}
	for _, typ := range []string{"github_workflow", "github_app_token_scope"} {
		f := finding.Finding{ResourceID: "resource", ResourceType: typ, OwnerSource: "codeowners", OwnerConfidence: "high", Metadata: map[string]string{"repo": "example/repo"}}
		link, err := svc.ownerLink(t.Context(), f)
		require.NoError(t, err)
		require.Equal(t, "example/repo", link.Repo)
	}
}
