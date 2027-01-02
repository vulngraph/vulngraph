package codefix

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func required(count int, codeowner bool, source string) asset.ReviewRequirement {
	return asset.ReviewRequirement{
		State: asset.ReviewRequired, Count: count, CodeOwner: codeowner, Source: source, AdminEnforced: asset.ReviewRequired,
		DismissesStale: true, BypassKnown: true,
	}
}

func withState(r asset.ReviewRequirement, state asset.ReviewState) asset.ReviewRequirement {
	r.State = state
	return r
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
		{"garbled state with every other fact in order", withState(required(1, false, asset.ReviewSourceBranchProtection), "maybe"), asset.CodeownersNoMatch, GateVulngraphApproval},
		{"unknown state with every other fact in order", withState(required(1, false, asset.ReviewSourceBranchProtection), asset.ReviewUnknown), asset.CodeownersNoMatch, GateVulngraphApproval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := DecideGate(tc.review, tc.codeowners)
			require.Equal(t, tc.want, g.Kind)
			assert.NotEmpty(t, g.Reason, "a gate always says why")
		})
	}
}

func TestDecideGate_EveryBindingFactMustBeObserved(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(r *asset.ReviewRequirement)
		want    string
		warning string
	}{
		{"all observed", func(*asset.ReviewRequirement) {}, GatePRReview, ""},
		{"last-push approval instead of stale dismissal", func(r *asset.ReviewRequirement) { r.DismissesStale, r.RequireLastPush = false, true }, GatePRReview, ""},
		{"administrators not bound", func(r *asset.ReviewRequirement) { r.AdminEnforced = asset.ReviewNotRequired }, GatePRReview, "admin may be able to merge without review"},
		{"administrator enforcement not observed", func(r *asset.ReviewRequirement) { r.AdminEnforced = asset.ReviewUnknown }, GatePRReview, "admin may be able to merge without review"},
		{"administrator enforcement zero value", func(r *asset.ReviewRequirement) { r.AdminEnforced = "" }, GatePRReview, "admin may be able to merge without review"},
		{"stale approvals survive a push", func(r *asset.ReviewRequirement) { r.DismissesStale, r.RequireLastPush = false, false }, GateVulngraphApproval, ""},
		{"bypass list not read", func(r *asset.ReviewRequirement) { r.BypassKnown = false }, GateVulngraphApproval, ""},
		{"bypass actors exist", func(r *asset.ReviewRequirement) { r.BypassCount = 2 }, GatePRReview, "2 bypass actor(s)"},
		{"bypass count set but not known", func(r *asset.ReviewRequirement) { r.BypassKnown, r.BypassCount = false, 2 }, GateVulngraphApproval, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := required(1, false, asset.ReviewSourceBranchProtection)
			tc.mutate(&r)
			g := DecideGate(r, asset.CodeownersAbsent)
			require.Equal(t, tc.want, g.Kind, g.Reason)
			assert.NotEmpty(t, g.Reason)
			if tc.warning == "" {
				assert.Empty(t, g.Warnings)
			} else {
				require.Len(t, g.Warnings, 1)
				assert.Contains(t, g.Warnings[0], tc.warning)
				assert.NotContains(t, g.Reason, "has no bypass actors")
				assert.NotContains(t, g.Reason, "binds administrators")
			}
		})
	}
}

func TestDecideGate_BreakGlassWarningsDoNotOverrideFailClosedChecks(t *testing.T) {
	r := required(1, false, asset.ReviewSourceRuleset)
	r.BypassCount, r.AdminEnforced = 3, asset.ReviewNotRequired
	g := DecideGate(r, asset.CodeownersAbsent)
	require.Equal(t, GatePRReview, g.Kind)
	require.Len(t, g.Warnings, 2)
	assert.Contains(t, g.Warnings[0], "3 bypass actor(s)")
	assert.Contains(t, g.Warnings[1], "admin may be able to merge without review")

	assert.Equal(t, GateVulngraphApproval, DecideGate(r, asset.CodeownersMatched).Kind)
	r.BypassKnown = false
	assert.Equal(t, GateVulngraphApproval, DecideGate(r, asset.CodeownersAbsent).Kind)
	r.BypassKnown = true
	r.DismissesStale = false
	assert.Equal(t, GateVulngraphApproval, DecideGate(r, asset.CodeownersAbsent).Kind)
}
