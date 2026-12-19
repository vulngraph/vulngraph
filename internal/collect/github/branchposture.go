package github

import (
	"slices"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// github_repo metadata keys that say, per posture check, whether the default
// branch has the gap: "true" it has, "false" it has not. Each is written only
// when the reads settle the question, and omitted otherwise, so a check reads
// absence as unknown and never as clean. The judgement lives here, once, so a
// check is a plain read of one key and carries no evaluability logic of its own.
const (
	metaReviewMissing        = "review_missing"
	metaReviewAdminsExempt   = "review_admins_exempt"
	metaReviewStaleKept      = "review_stale_kept"
	metaForcePushAllowed     = "force_push_allowed"
	metaStatusChecksMissing  = "status_checks_missing"
	metaRulesetBypassPresent = "ruleset_bypass_present"
)

// branchPosture judges the default branch from its review requirement and, when
// they were observed, its rules. A cut-short rule list proves a rule present,
// never absent, so it settles only what a rule it showed already decides.
// rulesObserved is false when rules is the zero value.
func branchPosture(req asset.ReviewRequirement, rules branchRules, rulesObserved bool) map[string]string {
	m := map[string]string{}
	complete := rulesObserved && rules.Complete
	required := req.State == asset.ReviewRequired
	if required || req.State == asset.ReviewNotRequired {
		reviewPosture(m, req, rules, rulesObserved, complete)
	}
	if !rulesObserved {
		return m
	}
	// A branch with no classic rule allows force pushes and requires no checks
	// (observeBranchRules); a field GitHub did not return leaves the key out.
	switch {
	case slices.Contains(rules.Types, "NON_FAST_FORWARD"):
		m[metaForcePushAllowed] = "false"
	case complete && rules.ClassicForcePush != nil:
		m[metaForcePushAllowed] = strconv.FormatBool(*rules.ClassicForcePush)
	}
	switch {
	case slices.Contains(rules.Types, "REQUIRED_STATUS_CHECKS") || slices.Contains(rules.Types, "WORKFLOWS"):
		m[metaStatusChecksMissing] = "false"
	case complete && rules.ClassicStatusChecks != nil:
		m[metaStatusChecksMissing] = strconv.FormatBool(!*rules.ClassicStatusChecks)
	}
	switch {
	case rules.BypassActors > 0:
		// A proven bypass actor is a finding even when another ruleset's list is unknown.
		m[metaRulesetBypassPresent] = "true"
	case !rules.BypassKnown:
	case complete:
		m[metaRulesetBypassPresent] = "false"
	}
	return m
}

// reviewPosture judges a branch whose review requirement is known. "Not
// required" is only as good as the rules behind it: the requirement reads a
// rule it could not classify as no review.
func reviewPosture(m map[string]string, req asset.ReviewRequirement, rules branchRules, rulesObserved, complete bool) {
	required := req.State == asset.ReviewRequired
	switch {
	case required:
		m[metaReviewMissing] = "false"
	case rulesObserved && rules.ReviewBypassKnown:
		// A bypass actor on a review ruleset is the bypass check's finding.
		m[metaReviewMissing] = strconv.FormatBool(rules.ReviewBypassActors == 0)
	}
	adminKnown := req.AdminEnforced == asset.ReviewRequired || req.AdminEnforced == asset.ReviewNotRequired
	switch {
	case !required && rulesObserved, required && req.Source != asset.ReviewSourceBranchProtection:
		// A ruleset review binds administrators; no review has nothing to exempt them from.
		m[metaReviewAdminsExempt] = "false"
	case required && complete && rules.ReviewBypassKnown && adminKnown:
		m[metaReviewAdminsExempt] = strconv.FormatBool(req.AdminEnforced == asset.ReviewNotRequired)
	}
	switch {
	case !required && rulesObserved && rules.ReviewBypassKnown, required && req.DismissesStale:
		// An unreturned bypass list leaves a review ruleset unclassified: it may bind and dismiss.
		m[metaReviewStaleKept] = "false"
	case required && complete && rules.ReviewBypassKnown:
		m[metaReviewStaleKept] = "true"
	}
}
