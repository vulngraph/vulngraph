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
//   - a push after an approval cannot ride on it: stale approvals are dismissed
//     or the last push needs another person's approval;
//   - the list of actors who may bypass the review was read.
//
// Bypass actors and administrator enforcement are reported as warnings, not
// assumed to protect the merge. Everything else needs a person's approval in
// Vulngraph first; an unread bypass list fails closed.
//
// codeowners is one of asset.Codeowners*. A file that was read but not stored
// (unknown) may cover the path, so it counts as covering.
func DecideGate(r asset.ReviewRequirement, codeowners string) Gate {
	switch {
	case r.State == asset.ReviewUnknown || (r.State != asset.ReviewRequired && r.State != asset.ReviewNotRequired):
		return needsApproval("the repo's review rule could not be read, so GitHub is not known to enforce a review")
	case r.State == asset.ReviewNotRequired:
		return needsApproval("no approving review was observed on the default branch, so nothing but a person in Vulngraph reviews this change")
	case r.Count < 1:
		return needsApproval("the review rule asks for no approving review")
	case !r.DismissesStale && !r.RequireLastPush:
		return needsApproval("the rule neither dismisses stale approvals nor requires approval of the last push, so a change pushed after the review would ride on it")
	case !r.BypassKnown:
		return needsApproval("the list of actors who may bypass the review was not read")
	}
	covered := codeowners != asset.CodeownersNoMatch && codeowners != asset.CodeownersAbsent
	if covered && !r.CodeOwner {
		return needsApproval(fmt.Sprintf("CODEOWNERS %s for the path but the default branch does not require a code owner's review", coverage(codeowners)))
	}
	g := Gate{Kind: GatePRReview, Reason: fmt.Sprintf("the default branch requires %d approving review(s) by people and does not let a later push ride on an approval", r.Count)}
	if r.BypassCount > 0 {
		g.Warnings = append(g.Warnings, fmt.Sprintf("a review rule lists %d bypass actor(s); verify merge protection before merging", r.BypassCount))
	}
	if r.AdminEnforced != asset.ReviewRequired {
		g.Warnings = append(g.Warnings, "review rule was not observed to bind administrators; an admin may be able to merge without review")
	}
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
