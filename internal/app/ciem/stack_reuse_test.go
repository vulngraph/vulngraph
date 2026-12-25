package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The updater side of a CloudFormation service role: updating an existing
// stack, directly or through a change set, runs the template as the stack's
// role with no iam:PassRole. Which stacks and roles exist is not collected,
// so the path is an unknown escalation, never proven and never dropped.
func TestAnalyze_StackUpdateIsAnUnknownEscalation(t *testing.T) {
	role := conditionRole(t, "deployer",
		condAllow("cloudformation:UpdateStack", "*", nil),
		condAllow("cloudformation:CreateChangeSet", "*", nil),
		condAllow("cloudformation:ExecuteChangeSet", "*", nil),
	)
	got := findingsByRule(AnalyzeIAMAssets(t.Context(), []asset.Asset{role}), role.ID)
	for _, id := range []string{"aws-privesc-29", "aws-privesc-30"} {
		f, ok := got[id]
		require.True(t, ok, id)
		require.Equal(t, EscalationUnknown, f.Escalation, id)
		require.Contains(t, f.EscalationDetail, "stacks and their roles are not collected", id)
	}
}
