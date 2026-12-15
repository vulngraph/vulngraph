package codefix

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// DecideGate decides who approves a code fix, from what was observed (ADR 107).
//
// GitHub's review is the approval, and the agent may open the pull request at
// once, only when everything below was observed to hold:
//   - the default branch requires at least one approving review by people and,
//     where CODEOWNERS covers the planned path, a code owner's review too;
//   - the rule binds administrators;
//   - a push after an approval cannot ride on it: stale approvals are dismissed
//     or the last push needs another person's approval;
//   - the list of actors who may bypass the review was read and is empty.
//
// Everything else needs a person's approval in Vulngraph first. The gate fails
// closed: what was not observed is unknown, and unknown never opens it.
//
// codeowners is one of asset.Codeowners*. A file that was read but not stored
// (unknown) may cover the path, so it counts as covering.
func DecideGate(r asset.ReviewRequirement, codeowners string) Gate {
	switch {
	case r.State == asset.ReviewUnknown || (r.State != asset.ReviewRequired && r.State != asset.ReviewNotRequired):
		return needsApproval("the repo's review rule could not be read, so GitHub is not known to enforce a review")
	case r.State == asset.ReviewNotRequired:
		return needsApproval("no approving review that nobody can bypass was observed on the default branch, so nothing but a person in Vulngraph reviews this change")
	case r.Count < 1:
		return needsApproval("the review rule asks for no approving review")
	case r.AdminEnforced != asset.ReviewRequired:
		return needsApproval("the review rule was not observed to bind administrators, so an admin may be able to merge without review")
	case !r.DismissesStale && !r.RequireLastPush:
		return needsApproval("the rule neither dismisses stale approvals nor requires approval of the last push, so a change pushed after the review would ride on it")
	case !r.BypassKnown:
		return needsApproval("the list of actors who may bypass the review was not read")
	case r.BypassCount > 0:
		return needsApproval(fmt.Sprintf("%d actor(s) may bypass the review rule", r.BypassCount))
	}
	covered := codeowners != asset.CodeownersNoMatch && codeowners != asset.CodeownersAbsent
	if covered && !r.CodeOwner {
		return needsApproval(fmt.Sprintf("CODEOWNERS %s for the path but the default branch does not require a code owner's review", coverage(codeowners)))
	}
	g := Gate{Kind: GatePRReview, Reason: fmt.Sprintf("the default branch requires %d approving review(s) by people, binds administrators, has no bypass actors and does not let a later push ride on an approval", r.Count)}
	if covered {
		g.Reason += "; CODEOWNERS " + coverage(codeowners) + " the path and a code owner's review is required"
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
