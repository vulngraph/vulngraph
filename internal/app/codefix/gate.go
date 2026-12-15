package codefix

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// DecideGate decides who approves a code fix, from what was observed (ADR 107).
//
// GitHub's review is the approval, and the agent may open the pull request at
// once, only when the default branch requires at least one approving review by
// people AND, where CODEOWNERS covers the planned path, a code owner's review
// too. Everything else needs a person's approval in Vulngraph first: an
// unprotected branch, a rule that could not be read, code-owner review missing
// where it would apply. The gate fails closed: nothing but a positive,
// observed review rule opens it.
//
// codeowners is one of asset.Codeowners*. A file that was read but not stored
// (unknown) may cover the path, so it counts as covering.
func DecideGate(r asset.ReviewRequirement, codeowners string) Gate {
	switch {
	case r.State == asset.ReviewUnknown || (r.State != asset.ReviewRequired && r.State != asset.ReviewNotRequired):
		return needsApproval("the repo's review rule could not be read, so GitHub is not known to enforce a review")
	case r.State == asset.ReviewNotRequired:
		return needsApproval("the default branch does not require an approving review, so nothing but a person in Vulngraph reviews this change")
	case r.Count < 1:
		return needsApproval("the review rule asks for no approving review")
	}
	covered := codeowners != asset.CodeownersNoMatch && codeowners != asset.CodeownersAbsent
	if covered && !r.CodeOwner {
		return needsApproval(fmt.Sprintf("CODEOWNERS %s for the path but the default branch does not require a code owner's review", coverage(codeowners)))
	}
	g := Gate{Kind: GatePRReview, Reason: fmt.Sprintf("the default branch requires %d approving review(s) by people", r.Count)}
	if covered {
		g.Reason += " and a code owner's review, and CODEOWNERS " + coverage(codeowners) + " for the path"
	}
	if r.AdminEnforced == asset.ReviewNotRequired {
		g.Caveats = append(g.Caveats, "the rule is not enforced for administrators: an admin can merge without review")
	}
	if r.Source == asset.ReviewSourceRuleset || r.Source == asset.ReviewSourceBoth {
		g.Caveats = append(g.Caveats, "a ruleset's bypass actors are not read: they may be able to merge without review")
	}
	return g
}

func coverage(codeowners string) string {
	if codeowners == asset.CodeownersMatched {
		return "covers"
	}
	return "may cover"
}

func needsApproval(reason string) Gate {
	return Gate{Kind: GateVulngraphApproval, Reason: reason}
}
