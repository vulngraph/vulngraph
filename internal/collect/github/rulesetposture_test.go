package github

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func ruleOf(typ, enforcement string, bypass *totalCount) reviewRule {
	r := reviewRule{Type: typ, RepositoryRuleset: &reviewRuleset{Enforcement: enforcement, BypassActors: bypass}}
	if typ == "PULL_REQUEST" {
		r.Parameters = &reviewParameters{} // asks for no approval
	}
	return r
}

func TestObserveBranchRules(t *testing.T) {
	zero := &totalCount{}
	yes, no := true, false
	for _, tc := range []struct {
		name      string
		classic   *reviewClassic
		rules     []reviewRule
		truncated bool
		want      branchRules
		observed  bool
	}{
		{
			name:     "no rules on a fully read list is an observation of none",
			want:     branchRules{Complete: true, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "active rules are recorded sorted and de-duplicated",
			rules:    []reviewRule{ruleOf("PULL_REQUEST", "ACTIVE", zero), ruleOf("DELETION", "ACTIVE", zero), ruleOf("PULL_REQUEST", "ACTIVE", zero)},
			want:     branchRules{Types: []string{"DELETION", "PULL_REQUEST"}, Complete: true, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "evaluate-only and disabled rulesets are ignored",
			rules:    []reviewRule{ruleOf("PULL_REQUEST", "EVALUATE", zero), ruleOf("DELETION", "DISABLED", zero)},
			want:     branchRules{Complete: true, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "bypass actors take the largest list among active rulesets",
			rules:    []reviewRule{ruleOf("PULL_REQUEST", "ACTIVE", &totalCount{TotalCount: 2}), ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 1}), ruleOf("NON_FAST_FORWARD", "EVALUATE", &totalCount{TotalCount: 9})},
			want:     branchRules{Types: []string{"DELETION", "PULL_REQUEST"}, Complete: true, BypassActors: 2, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "an active ruleset whose bypass list was not returned leaves the count unknown",
			rules:    []reviewRule{ruleOf("PULL_REQUEST", "ACTIVE", nil)},
			want:     branchRules{Types: []string{"PULL_REQUEST"}, Complete: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name: "the review bypass count is the largest list among rulesets whose pull-request rule asks for an approval",
			rules: []reviewRule{
				pullRequestRule(1, false),
				withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{TotalCount: 3}),
				withRuleset(pullRequestRule(0, false), "ACTIVE", &totalCount{TotalCount: 7}),
				ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 9}),
			},
			want:     branchRules{Types: []string{"DELETION", "PULL_REQUEST"}, Complete: true, BypassActors: 9, BypassKnown: true, ReviewBypassActors: 3, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "a deletion-only ruleset with a bypass actor leaves the review bypass at zero",
			rules:    []reviewRule{ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 1})},
			want:     branchRules{Types: []string{"DELETION"}, Complete: true, BypassActors: 1, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "a review ruleset whose bypass list was not returned leaves the review bypass unknown",
			rules:    []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)},
			want:     branchRules{Types: []string{"PULL_REQUEST"}, Complete: true},
			observed: true,
		},
		{
			name:     "an active pull-request rule whose parameters were not returned is not observed",
			rules:    []reviewRule{{Type: "PULL_REQUEST", RepositoryRuleset: &reviewRuleset{Enforcement: "ACTIVE", BypassActors: &totalCount{TotalCount: 2}}}},
			observed: false,
		},
		{
			name:     "an evaluate-only pull-request rule without parameters is ignored",
			rules:    []reviewRule{{Type: "PULL_REQUEST", RepositoryRuleset: &reviewRuleset{Enforcement: "EVALUATE", BypassActors: &totalCount{}}}},
			want:     branchRules{Complete: true, BypassKnown: true, ReviewBypassKnown: true},
			observed: true,
		},
		{
			name:     "a rule whose ruleset was not returned might be active: not observed",
			rules:    []reviewRule{{Type: "PULL_REQUEST"}},
			observed: false,
		},
		{
			name:     "a ruleset with no enforcement is not observed",
			rules:    []reviewRule{ruleOf("PULL_REQUEST", "", zero)},
			observed: false,
		},
		{
			name:      "a cut-short list with no active rule is not observed",
			rules:     []reviewRule{ruleOf("PULL_REQUEST", "EVALUATE", zero)},
			truncated: true,
			observed:  false,
		},
		{
			name:      "a cut-short list with an active rule is observed but incomplete",
			rules:     []reviewRule{ruleOf("DELETION", "ACTIVE", zero)},
			truncated: true,
			want:      branchRules{Types: []string{"DELETION"}, BypassKnown: true, ReviewBypassKnown: true},
			observed:  true,
		},
		{
			name:     "the classic force-push setting is carried",
			classic:  &reviewClassic{AllowsForcePushes: &yes, RequiresStatusChecks: &no},
			want:     branchRules{Complete: true, BypassKnown: true, ReviewBypassKnown: true, ClassicForcePush: &yes, ClassicStatusChecks: &no},
			observed: true,
		},
		{
			name:     "a classic rule that forbids force pushes",
			classic:  &reviewClassic{AllowsForcePushes: &no},
			want:     branchRules{Complete: true, BypassKnown: true, ReviewBypassKnown: true, ClassicForcePush: &no},
			observed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := observeBranchRules(tc.classic, tc.rules, tc.truncated)
			require.Equal(t, tc.observed, ok)
			if tc.observed {
				if tc.classic == nil {
					// No classic rule: force pushes are not blocked and no status check is required.
					tc.want.ClassicForcePush, tc.want.ClassicStatusChecks = &yes, &no
				}
				require.Equal(t, tc.want, got)
			}
		})
	}
}

func TestBranchRulesMetadata(t *testing.T) {
	no := false
	require.Equal(t, map[string]string{
		"ruleset_coverage": "observed", "ruleset_rule_types": "DELETION,PULL_REQUEST", "ruleset_rules_complete": "true",
		"ruleset_bypass_actors": "2", "ruleset_review_bypass_actors": "1", "classic_allows_force_push": "false", "classic_requires_status_checks": "false",
	}, branchRules{Types: []string{"DELETION", "PULL_REQUEST"}, Complete: true, BypassActors: 2, BypassKnown: true, ReviewBypassActors: 1, ReviewBypassKnown: true, ClassicForcePush: &no, ClassicStatusChecks: &no}.Metadata())

	require.Equal(t, map[string]string{
		"ruleset_coverage": "observed", "ruleset_rule_types": "", "ruleset_rules_complete": "false",
	}, branchRules{}.Metadata(), "an unknown bypass count and an unread force-push setting are omitted, never zero or false")
}

func TestCollectReviewRequirements_RuleFixtures(t *testing.T) {
	classic := map[string]any{"requiresApprovingReviews": false, "allowsForcePushes": false}
	f := &reviewFake{
		refs: map[string]any{
			"org/classic-only":   ref(classic, nil, false),
			"org/ruleset-only":   ref(nil, []map[string]any{prRuleJSON("ACTIVE", 0)}, false),
			"org/both":           ref(classic, []map[string]any{prRuleJSON("ACTIVE", 0)}, false),
			"org/neither":        ref(nil, nil, false),
			"org/bypass":         ref(nil, []map[string]any{prRuleJSON("ACTIVE", 3)}, false),
			"org/eval-only":      ref(nil, []map[string]any{prRuleJSON("EVALUATE", 0)}, false),
			"org/truncated-bare": ref(nil, nil, true),
			"org/truncated-rule": ref(nil, []map[string]any{prRuleJSON("ACTIVE", 0)}, true),
			"org/null":           nil,
		},
		forbid: map[string]bool{"org/denied": true},
	}
	srv := reviewServer(t, f)
	c := newTestCollector(srv)
	names := []string{"org/classic-only", "org/ruleset-only", "org/both", "org/neither", "org/bypass", "org/eval-only", "org/truncated-bare", "org/truncated-rule", "org/null", "org/denied", "org/unobserved"}
	bp := map[string]string{}
	for _, n := range names {
		if n != "org/unobserved" {
			bp[n] = branchProtectionDisabled
		}
	}

	_, got := c.collectReviewRequirements(context.Background(), srv.URL, "tok", bpRepos(names...), bp)

	require.Equal(t, "", got["org/classic-only"].Metadata()["ruleset_rule_types"])
	require.Equal(t, "false", got["org/classic-only"].Metadata()["classic_allows_force_push"])
	require.Equal(t, "PULL_REQUEST", got["org/ruleset-only"].Metadata()["ruleset_rule_types"], "a ruleset-only repo shows its rule")
	require.Equal(t, "PULL_REQUEST", got["org/both"].Metadata()["ruleset_rule_types"])
	require.Contains(t, got, "org/neither")
	require.Equal(t, "", got["org/neither"].Metadata()["ruleset_rule_types"])
	require.Equal(t, "3", got["org/bypass"].Metadata()["ruleset_bypass_actors"])
	require.Equal(t, "", got["org/eval-only"].Metadata()["ruleset_rule_types"], "an evaluate-only ruleset binds nothing")
	require.Equal(t, "false", got["org/truncated-rule"].Metadata()["ruleset_rules_complete"])
	for _, unobserved := range []string{"org/truncated-bare", "org/null", "org/denied", "org/unobserved"} {
		require.NotContains(t, got, unobserved, "%s was not read: no rule keys, never an empty rule list", unobserved)
	}
}
