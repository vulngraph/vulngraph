package github

import (
	"slices"
	"strconv"
	"strings"
)

// github_repo metadata keys describing the rules that bind a default branch.
// They are written only for a repo whose rules were observed; an unobserved one
// carries none, and a check reads their absence as unknown, never as no rules.
// The other findings of the branch (branchPosture) are written beside them.
const (
	metaRulesetCoverage     = "ruleset_coverage"
	metaRulesetRuleTypes    = "ruleset_rule_types"
	metaRulesetBypassActors = "ruleset_bypass_actors"

	rulesetCoverageObserved = "observed"
)

// branchRules is what one read says about the default branch's rules.
type branchRules struct {
	// Types are the distinct rule types of active rulesets, sorted.
	Types []string
	// Complete: the rule list was read to its end. A cut-short list proves a
	// type is present, never that one is absent.
	Complete bool
	// BypassActors is the largest bypass list among the active rulesets that
	// bind the branch. It means something only when BypassKnown.
	BypassActors int
	BypassKnown  bool
	// ReviewBypassActors is the largest bypass list among the active rulesets
	// whose pull-request rule asks for an approval: the ones that decide whether
	// the review gate binds everyone. It means something only when
	// ReviewBypassKnown.
	ReviewBypassActors    int
	ReviewBypassKnown     bool
	HasActiveReviewRule   bool
	AnyRuleDismissesStale bool
	ClassicReviewBypass   *int
	// ClassicForcePush and ClassicStatusChecks are whether the classic rule
	// allows force pushes and requires status checks. A branch with no classic
	// rule allows the first and requires neither, decided in this one read; nil
	// when the field was not returned.
	ClassicForcePush    *bool
	ClassicStatusChecks *bool
}

// observeBranchRules reads the rules binding a branch. Only an active ruleset
// counts: evaluate-only and disabled ones are ignored. It reports false, and
// the caller writes nothing, when the rules cannot be judged: a rule whose
// ruleset or enforcement was not returned might be active, and a cut-short list
// with no active rule may hold one on the next page.
func observeBranchRules(classic *reviewClassic, rules []reviewRule, truncated bool) (branchRules, bool) {
	out := branchRules{Complete: !truncated, BypassKnown: true, ReviewBypassKnown: true}
	if classic != nil {
		out.ClassicForcePush, out.ClassicStatusChecks = classic.AllowsForcePushes, classic.RequiresStatusChecks
		if classic.RequiresApprovingReviews && classic.RequiredApprovingReviewCount > 0 {
			out.HasActiveReviewRule = true
			out.AnyRuleDismissesStale = classic.DismissesStaleReviews
		}
		if classic.RequiresApprovingReviews && classic.BypassPullRequestAllowances != nil {
			out.ClassicReviewBypass = &classic.BypassPullRequestAllowances.TotalCount
		}
	} else {
		allowed, required := true, false
		out.ClassicForcePush, out.ClassicStatusChecks = &allowed, &required
	}
	for _, r := range rules {
		rs := r.RepositoryRuleset
		if rs == nil || rs.Enforcement == "" {
			return branchRules{}, false
		}
		if rs.Enforcement != "ACTIVE" {
			continue
		}
		if r.Type == "PULL_REQUEST" && r.Parameters == nil {
			// Its approval count was not returned; reading that as zero would report no review rule.
			return branchRules{}, false
		}
		if !slices.Contains(out.Types, r.Type) {
			out.Types = append(out.Types, r.Type)
		}
		reviewRule := r.Type == "PULL_REQUEST" && r.Parameters != nil && r.Parameters.RequiredApprovingReviewCount >= 1
		if reviewRule {
			out.HasActiveReviewRule = true
			out.AnyRuleDismissesStale = out.AnyRuleDismissesStale || r.Parameters.DismissStaleReviewsOnPush
		}
		if rs.BypassActors == nil {
			out.BypassKnown = false
			out.ReviewBypassKnown = out.ReviewBypassKnown && !reviewRule
			continue
		}
		out.BypassActors = max(out.BypassActors, rs.BypassActors.TotalCount)
		if reviewRule {
			out.ReviewBypassActors = max(out.ReviewBypassActors, rs.BypassActors.TotalCount)
		}
	}
	if truncated && len(out.Types) == 0 {
		return branchRules{}, false
	}
	slices.Sort(out.Types)
	return out, true
}

// Metadata is the observation as repo metadata. The bypass count is written
// only when every active ruleset returned its list. What the checks judge from
// the rest of it is branchPosture.
func (b branchRules) Metadata() map[string]string {
	m := map[string]string{
		metaRulesetCoverage:  rulesetCoverageObserved,
		metaRulesetRuleTypes: strings.Join(b.Types, ","),
	}
	if b.ClassicReviewBypass != nil {
		m["classic_review_bypass_actors"] = strconv.Itoa(*b.ClassicReviewBypass)
	}
	if b.BypassKnown {
		m[metaRulesetBypassActors] = strconv.Itoa(b.BypassActors)
	}
	return m
}
