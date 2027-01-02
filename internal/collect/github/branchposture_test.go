package github

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// posture runs the reads the collector runs for one branch and returns the
// derived keys.
func posture(classic *reviewClassic, rules []reviewRule, truncated bool) map[string]string {
	br, ok := observeBranchRules(classic, rules, truncated)
	return branchPosture(combineReview(classic, rules, truncated), br, ok)
}

func classicReview(admin, stale bool) *reviewClassic {
	no := false
	return &reviewClassic{RequiresApprovingReviews: true, RequiredApprovingReviewCount: 1, IsAdminEnforced: admin,
		DismissesStaleReviews: stale, AllowsForcePushes: &no, RequiresStatusChecks: &no, BypassPullRequestAllowances: &totalCount{}}
}

func TestBranchPosture(t *testing.T) {
	zero := &totalCount{}
	yes := true
	evaluateOnly := make([]reviewRule, 20)
	for i := range evaluateOnly {
		evaluateOnly[i] = ruleOf("PULL_REQUEST", "EVALUATE", zero)
	}
	for _, tc := range []struct {
		name      string
		classic   *reviewClassic
		rules     []reviewRule
		truncated bool
		want      map[string]string
	}{
		{
			name: "nothing binds the branch",
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "false"},
		},
		{
			name:    "classic review that exempts administrators and keeps stale approvals",
			classic: classicReview(false, false),
			want: map[string]string{"review_missing": "false", "review_admins_exempt": "true", "review_stale_kept": "true",
				"force_push_allowed": "false", "status_checks_missing": "true", "ruleset_bypass_present": "false"},
		},
		{
			name:    "classic review that binds administrators and dismisses stale approvals",
			classic: classicReview(true, true),
			want: map[string]string{"review_missing": "false", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "false", "status_checks_missing": "true", "ruleset_bypass_present": "false"},
		},
		{
			name:    "classic rule that allows force pushes and requires checks",
			classic: &reviewClassic{AllowsForcePushes: &yes, RequiresStatusChecks: &yes},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "false", "ruleset_bypass_present": "false"},
		},
		{
			name:  "ruleset review with a bypass actor",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{TotalCount: 2})},
			want: map[string]string{"review_admins_exempt": "false", "review_stale_kept": "true", "force_push_allowed": "true",
				"status_checks_missing": "true", "ruleset_bypass_present": "true", "review_missing": "false"},
		},
		{
			name:  "a bypass actor on an unrelated ruleset does not hide a missing review",
			rules: []reviewRule{ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 1})},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "true"},
		},
		{
			name:  "a review ruleset with a bypass actor: the bypass check reports it, not the missing review",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{TotalCount: 1}), ruleOf("DELETION", "ACTIVE", zero)},
			want: map[string]string{"review_missing": "false", "review_admins_exempt": "false", "review_stale_kept": "true",
				"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "true"},
		},
		{
			name:  "a review ruleset whose bypass list was not returned: the missing review is unknown and no bypass is claimed",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)},
			want: map[string]string{"review_admins_exempt": "false", "review_stale_kept": "true",
				"force_push_allowed": "true", "status_checks_missing": "true"},
		},
		{
			name:    "a classic review beside a ruleset with an unknown bypass list: stale review settings are known",
			classic: classicReview(false, false),
			rules:   []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)},
			want:    map[string]string{"review_missing": "false", "review_stale_kept": "true", "force_push_allowed": "false", "status_checks_missing": "true"},
		},
		{
			name:  "a proven bypass actor is a finding although another ruleset's list was not returned",
			rules: []reviewRule{ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 1}), ruleOf("CREATION", "ACTIVE", nil)},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "true"},
		},
		{
			name:  "no proven bypass actor and one list not returned: unknown",
			rules: []reviewRule{ruleOf("DELETION", "ACTIVE", zero), ruleOf("CREATION", "ACTIVE", nil)},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "true"},
		},
		{
			name:  "evaluate-only review ruleset binds nothing",
			rules: []reviewRule{withRuleset(pullRequestRule(1, false), "EVALUATE", zero)},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "false"},
		},
		{
			name:  "rulesets that block force pushes and require checks",
			rules: []reviewRule{ruleOf("NON_FAST_FORWARD", "ACTIVE", zero), ruleOf("REQUIRED_STATUS_CHECKS", "ACTIVE", zero)},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "false", "status_checks_missing": "false", "ruleset_bypass_present": "false"},
		},
		{
			name:  "a required-workflows rule counts as required checks",
			rules: []reviewRule{ruleOf("WORKFLOWS", "ACTIVE", zero)},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"force_push_allowed": "true", "status_checks_missing": "false", "ruleset_bypass_present": "false"},
		},
		{
			name:    "classic fields not returned leave force push and checks unknown",
			classic: &reviewClassic{},
			want: map[string]string{"review_missing": "true", "review_admins_exempt": "false", "review_stale_kept": "false",
				"ruleset_bypass_present": "false"},
		},
		{
			name:      "a cut-short list that shows a review rule settles only what that rule decides",
			classic:   classicReview(false, false),
			rules:     []reviewRule{ruleOf("DELETION", "ACTIVE", zero)},
			truncated: true,
			want:      map[string]string{"review_missing": "false"},
		},
		{
			name:      "a cut-short list that shows a force-push rule",
			rules:     []reviewRule{ruleOf("NON_FAST_FORWARD", "ACTIVE", zero)},
			truncated: true,
			want:      map[string]string{"force_push_allowed": "false"},
		},
		{
			name:      "a cut-short list that shows a bypass actor",
			rules:     []reviewRule{ruleOf("DELETION", "ACTIVE", &totalCount{TotalCount: 1})},
			truncated: true,
			want:      map[string]string{"ruleset_bypass_present": "true"},
		},
		{
			name:      "a cut-short list of evaluate-only rules is unobserved",
			classic:   classicReview(false, false),
			rules:     evaluateOnly,
			truncated: true,
			want:      map[string]string{"review_missing": "false"},
		},
		{
			name:  "a rule whose ruleset was not returned is unobserved, and no review is not a finding",
			rules: []reviewRule{{Type: "PULL_REQUEST"}},
			want:  map[string]string{},
		},
		{
			name:  "an active pull-request rule without parameters is unobserved",
			rules: []reviewRule{{Type: "PULL_REQUEST", RepositoryRuleset: &reviewRuleset{Enforcement: "ACTIVE", BypassActors: &totalCount{TotalCount: 2}}}},
			want:  map[string]string{},
		},
		{
			name:    "a classic review beside an unobserved list: only a ruleset review settles administrators and stale approvals",
			classic: classicReview(false, true),
			rules:   []reviewRule{{Type: "PULL_REQUEST"}},
			want:    map[string]string{"review_missing": "false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, posture(tc.classic, tc.rules, tc.truncated))
		})
	}
}

func TestBranchPosture_UnknownReviewWritesOnlyRuleKeys(t *testing.T) {
	br, ok := observeBranchRules(nil, nil, false)
	require.True(t, ok)
	got := branchPosture(asset.UnknownReview(), br, ok)
	require.Equal(t, map[string]string{"force_push_allowed": "true", "status_checks_missing": "true", "ruleset_bypass_present": "false"}, got)
	require.Empty(t, branchPosture(asset.UnknownReview(), branchRules{}, false))
}

// The derived keys, run through the real checks: a gap fires, an unobserved
// branch neither fires nor can close a finding, and no review rule is not a
// gap when the rules behind it could not be classified.
func TestBranchPosture_ChecksOverTheDerivedKeys(t *testing.T) {
	reg := checks.Default()
	ids := []string{"github-repo-no-required-review", "github-repo-admins-bypass-review", "github-repo-stale-reviews-not-dismissed",
		"github-repo-force-push-allowed", "github-repo-ruleset-bypass-actors", "github-repo-no-required-status-checks"}
	type outcome struct{ violates, evaluable bool }
	for _, tc := range []struct {
		name    string
		classic *reviewClassic
		rules   []reviewRule
		trunc   bool
		want    map[string]outcome
	}{
		{"classic review, administrators exempt", classicReview(false, false), nil, false, map[string]outcome{
			"github-repo-no-required-review": {false, true}, "github-repo-admins-bypass-review": {true, true},
			"github-repo-stale-reviews-not-dismissed": {true, true}, "github-repo-force-push-allowed": {false, true},
			"github-repo-ruleset-bypass-actors": {false, true}, "github-repo-no-required-status-checks": {true, true}}},
		{"classic review, list cut short beside a DELETION rule", classicReview(false, false), []reviewRule{ruleOf("DELETION", "ACTIVE", &totalCount{})}, true, map[string]outcome{
			"github-repo-no-required-review": {false, true}, "github-repo-admins-bypass-review": {false, false},
			"github-repo-stale-reviews-not-dismissed": {false, false}, "github-repo-force-push-allowed": {false, false},
			"github-repo-ruleset-bypass-actors": {false, false}, "github-repo-no-required-status-checks": {false, false}}},
		{"20 evaluate-only rules, cut short", classicReview(false, false), func() []reviewRule {
			r := make([]reviewRule, 20)
			for i := range r {
				r[i] = ruleOf("PULL_REQUEST", "EVALUATE", &totalCount{})
			}
			return r
		}(), true, map[string]outcome{
			"github-repo-no-required-review": {false, true}, "github-repo-admins-bypass-review": {false, false},
			"github-repo-stale-reviews-not-dismissed": {false, false}, "github-repo-force-push-allowed": {false, false},
			"github-repo-ruleset-bypass-actors": {false, false}, "github-repo-no-required-status-checks": {false, false}}},
		{"review ruleset whose bypass list was not returned", nil, []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)}, false, map[string]outcome{
			"github-repo-no-required-review": {false, false}, "github-repo-admins-bypass-review": {false, true},
			"github-repo-stale-reviews-not-dismissed": {true, true}, "github-repo-force-push-allowed": {true, true},
			"github-repo-ruleset-bypass-actors": {false, false}, "github-repo-no-required-status-checks": {true, true}}},
		{"classic review beside such a ruleset", classicReview(false, false), []reviewRule{withRuleset(pullRequestRule(1, false), "ACTIVE", nil)}, false, map[string]outcome{
			"github-repo-no-required-review": {false, true}, "github-repo-admins-bypass-review": {false, false},
			"github-repo-stale-reviews-not-dismissed": {true, true}, "github-repo-force-push-allowed": {false, true},
			"github-repo-ruleset-bypass-actors": {false, false}, "github-repo-no-required-status-checks": {true, true}}},
		{"rule with no ruleset", nil, []reviewRule{{Type: "PULL_REQUEST"}}, false, map[string]outcome{
			"github-repo-no-required-review": {false, false}, "github-repo-admins-bypass-review": {false, false},
			"github-repo-stale-reviews-not-dismissed": {false, false}, "github-repo-force-push-allowed": {false, false},
			"github-repo-ruleset-bypass-actors": {false, false}, "github-repo-no-required-status-checks": {false, false}}},
		{"classic rule deleted: no review, rules read", nil, nil, false, map[string]outcome{
			"github-repo-no-required-review": {true, true}, "github-repo-admins-bypass-review": {false, true},
			"github-repo-stale-reviews-not-dismissed": {false, true}, "github-repo-force-push-allowed": {true, true},
			"github-repo-ruleset-bypass-actors": {false, true}, "github-repo-no-required-status-checks": {true, true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := map[string]string{"archived": "false"}
			for k, v := range posture(tc.classic, tc.rules, tc.trunc) {
				meta[k] = v
			}
			a := asset.Asset{ID: "org/r", Type: "github_repo", Provider: asset.ProviderGitHub, Metadata: meta}
			for _, id := range ids {
				c, ok := reg.ByID(id)
				require.True(t, ok)
				require.Equal(t, tc.want[id], outcome{c.Violates(a), c.Evaluable(a)}, id)
			}
		})
	}
}

func TestThirdPartyPosture(t *testing.T) {
	suspended := "2026-01-01T00:00:00Z"
	inst := func(coverage, selection string, perms map[string]string, suspendedAt *string) appInstallation {
		return appInstallation{Coverage: coverage, Selection: selection, Permissions: perms, SuspendedAt: suspendedAt}
	}
	judged := func(highRisk, allRepos, susp string) map[string]string {
		return map[string]string{"third_party_high_risk_write": highRisk, "third_party_all_repos_write": allRepos, "third_party_suspended": susp}
	}
	for _, tc := range []struct {
		name         string
		i            appInstallation
		relationship string
		want         map[string]string
	}{
		{"contents write on selected repositories", inst("observed", "selected", map[string]string{"contents": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"any write on all repositories", inst("observed", "all", map[string]string{"issues": "write"}, nil), "third_party", judged("false", "true", "false")},
		{"admin level counts as write", inst("observed", "all", map[string]string{"secrets": "admin"}, nil), "third_party", judged("true", "true", "false")},
		{"read-only", inst("observed", "all", map[string]string{"contents": "read", "administration": "read"}, nil), "third_party", judged("false", "false", "false")},
		{"look-alike permission name", inst("observed", "all", map[string]string{"contents_extra": "write"}, nil), "third_party", judged("false", "false", "false")},
		{"each widened permission", inst("observed", "selected", map[string]string{"organization_administration": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"members", inst("observed", "selected", map[string]string{"members": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"dependabot secrets", inst("observed", "selected", map[string]string{"dependabot_secrets": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"organization dependabot secrets write", inst("observed", "selected", map[string]string{"organization_dependabot_secrets": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"organization dependabot secrets read", inst("observed", "selected", map[string]string{"organization_dependabot_secrets": "read"}, nil), "third_party", judged("false", "false", "false")},
		{"organization personal access tokens write", inst("observed", "selected", map[string]string{"organization_personal_access_tokens": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"organization personal access tokens read", inst("observed", "selected", map[string]string{"organization_personal_access_tokens": "read"}, nil), "third_party", judged("false", "false", "false")},
		{"codespaces secrets", inst("observed", "selected", map[string]string{"codespaces_secrets": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"organization codespaces secrets", inst("observed", "selected", map[string]string{"organization_codespaces_secrets": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"packages and variables are not high risk", inst("observed", "selected", map[string]string{"packages": "write", "actions_variables": "write"}, nil), "third_party", judged("false", "false", "false")},
		{"organization hooks", inst("observed", "selected", map[string]string{"organization_hooks": "write"}, nil), "third_party", judged("true", "false", "false")},
		{"suspended grants nothing", inst("observed", "all", map[string]string{"contents": "write"}, &suspended), "third_party", judged("false", "false", "true")},
		{"own App", inst("observed", "all", map[string]string{"contents": "write"}, nil), "own", judged("false", "false", "false")},
		{"first-party App", inst("observed", "all", map[string]string{"contents": "write"}, nil), "first_party", judged("false", "false", "false")},
		{"enterprise-owned App", inst("observed", "all", map[string]string{"contents": "write"}, nil), "enterprise_owned", judged("false", "false", "false")},
		{"relationship unknown", inst("observed", "all", map[string]string{"contents": "write"}, nil), "unknown", nil},
		{"row kept from an earlier sweep", inst("unknown", "all", map[string]string{"contents": "write"}, nil), "third_party", nil},
		{"permissions not read", inst("observed", "all", nil, nil), "third_party", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, thirdPartyPosture(tc.i, tc.relationship))
		})
	}
}

func TestStaleReviewStrictestRuleAndTruncation(t *testing.T) {
	keep := withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{})
	dismiss := withRuleset(pullRequestRule(1, false), "ACTIVE", &totalCount{})
	dismiss.Parameters.DismissStaleReviewsOnPush = true
	require.Equal(t, "false", posture(classicReview(true, true), []reviewRule{keep}, false)[metaReviewStaleKept])
	require.Equal(t, "false", posture(nil, []reviewRule{keep, dismiss}, false)[metaReviewStaleKept])
	require.NotContains(t, posture(classicReview(true, false), []reviewRule{keep}, true), metaReviewStaleKept)
	require.NotContains(t, posture(classicReview(true, true), []reviewRule{keep}, true), metaReviewStaleKept)
	nonReview := &reviewClassic{BypassPullRequestAllowances: &totalCount{TotalCount: 4}}
	rules, ok := observeBranchRules(nonReview, nil, false)
	require.True(t, ok)
	require.NotContains(t, rules.Metadata(), "classic_review_bypass_actors")
	rules, ok = observeBranchRules(nil, []reviewRule{keep}, false)
	require.True(t, ok)
	require.NotContains(t, branchPosture(asset.UnknownReview(), rules, true), metaReviewStaleKept)
}
