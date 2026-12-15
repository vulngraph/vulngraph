package codefix

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func required(count int, codeowner bool, source string) asset.ReviewRequirement {
	return asset.ReviewRequirement{State: asset.ReviewRequired, Count: count, CodeOwner: codeowner, Source: source, AdminEnforced: asset.ReviewRequired}
}

func TestDecideGate(t *testing.T) {
	for _, tc := range []struct {
		name       string
		review     asset.ReviewRequirement
		codeowners string
		want       string
	}{
		{"protected and required, CODEOWNERS covers the path, code-owner review required", required(1, true, asset.ReviewSourceBranchProtection), asset.CodeownersMatched, GatePRReview},
		{"protected and required, no CODEOWNERS match", required(1, false, asset.ReviewSourceBranchProtection), asset.CodeownersNoMatch, GatePRReview},
		{"protected and required, repo has no CODEOWNERS file", required(2, false, asset.ReviewSourceBranchProtection), asset.CodeownersAbsent, GatePRReview},
		{"required without code-owner review where CODEOWNERS covers the path", required(1, false, asset.ReviewSourceBranchProtection), asset.CodeownersMatched, GateVulngraphApproval},
		{"required without code-owner review where CODEOWNERS may cover the path", required(1, false, asset.ReviewSourceBranchProtection), asset.CodeownersUnknown, GateVulngraphApproval},
		{"code-owner review required, CODEOWNERS unknown", required(1, true, asset.ReviewSourceBranchProtection), asset.CodeownersUnknown, GatePRReview},
		{"ruleset only", required(1, true, asset.ReviewSourceRuleset), asset.CodeownersMatched, GatePRReview},
		{"ruleset only, no code-owner review where CODEOWNERS covers", required(1, false, asset.ReviewSourceRuleset), asset.CodeownersMatched, GateVulngraphApproval},
		{"unprotected", asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone}, asset.CodeownersNoMatch, GateVulngraphApproval},
		{"unknown", asset.UnknownReview(), asset.CodeownersNoMatch, GateVulngraphApproval},
		{"zero value (a repo never read)", asset.ReviewRequirement{}, asset.CodeownersNoMatch, GateVulngraphApproval},
		{"required with a count of zero", asset.ReviewRequirement{State: asset.ReviewRequired, Count: 0}, asset.CodeownersNoMatch, GateVulngraphApproval},
		{"garbled state", asset.ReviewRequirement{State: "maybe", Count: 3}, asset.CodeownersNoMatch, GateVulngraphApproval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := DecideGate(tc.review, tc.codeowners)
			require.Equal(t, tc.want, g.Kind)
			assert.NotEmpty(t, g.Reason, "a gate always says why")
		})
	}
}

func TestDecideGate_CaveatsNameWhatTheRuleDoesNotBind(t *testing.T) {
	r := required(1, false, asset.ReviewSourceBranchProtection)
	r.AdminEnforced = asset.ReviewNotRequired
	g := DecideGate(r, asset.CodeownersNoMatch)
	require.Equal(t, GatePRReview, g.Kind)
	assert.Contains(t, g.Caveats[0], "administrators")

	g = DecideGate(required(1, false, asset.ReviewSourceRuleset), asset.CodeownersAbsent)
	require.Equal(t, GatePRReview, g.Kind)
	assert.Contains(t, g.Caveats[0], "bypass actors")
}
