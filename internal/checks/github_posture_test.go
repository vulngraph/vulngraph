package checks

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func repoAsset(meta map[string]string) asset.Asset {
	return asset.Asset{ID: "org/repo", Type: "github_repo", Provider: asset.ProviderGitHub, Metadata: meta}
}

func installAsset(meta map[string]string) asset.Asset {
	return asset.Asset{ID: "github:installation:1", Type: "github_app_installation", Provider: asset.ProviderGitHub, Metadata: meta}
}

// with returns base overlaid with extra.
func with(base map[string]string, extra map[string]string) map[string]string {
	out := maps.Clone(base)
	maps.Copy(out, extra)
	return out
}

type postureCase struct {
	name string
	meta map[string]string
	want bool
}

func runPostureCases(t *testing.T, id string, build func(map[string]string) asset.Asset, cases []postureCase) {
	t.Helper()
	c, ok := Default().ByID(id)
	require.Truef(t, ok, "%s must be registered", id)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, c.Violates(build(tc.meta)))
		})
	}
}

func TestGitHubNoBranchProtection_RulesetAware(t *testing.T) {
	classicOff := map[string]string{"branch_protection": "disabled", "archived": "false"}
	runPostureCases(t, "github-no-branch-protection", repoAsset, []postureCase{
		{"no classic rule, rules read, none active", with(classicOff, map[string]string{"ruleset_coverage": "observed", "ruleset_rule_types": ""}), true},
		{"ruleset-only repository is protected", with(classicOff, map[string]string{"ruleset_coverage": "observed", "ruleset_rule_types": "PULL_REQUEST"}), false},
		{"any active rule counts as protection", with(classicOff, map[string]string{"ruleset_coverage": "observed", "ruleset_rule_types": "DELETION"}), false},
		{"classic protection present", map[string]string{"branch_protection": "enabled", "ruleset_coverage": "observed", "ruleset_rule_types": ""}, false},
		{"rules unobserved: no finding", classicOff, false},

		{"archived", with(classicOff, map[string]string{"archived": "true", "ruleset_coverage": "observed", "ruleset_rule_types": ""}), false},
	})
}

func TestGitHubNoBranchProtection_UnobservedRulesIsNotEvaluable(t *testing.T) {
	c, _ := Default().ByID("github-no-branch-protection")
	unread := repoAsset(map[string]string{"branch_protection": "disabled", "archived": "false"})
	require.False(t, c.Violates(unread))
	require.False(t, c.Evaluable(unread), "silence on unread rules must not close an open finding as fixed")
	protected := repoAsset(map[string]string{"branch_protection": "disabled", "ruleset_coverage": "observed", "ruleset_rule_types": "PULL_REQUEST"})
	require.True(t, c.Evaluable(protected), "a ruleset that was read and binds the branch is a real fix")
}

func TestGitHubRepoNoRequiredReview(t *testing.T) {
	base := map[string]string{"review_required": "false", "archived": "false", "ruleset_coverage": "observed", "ruleset_bypass_actors": "0", "ruleset_review_bypass_actors": "0", "review_bypass_actors": "unknown"}
	runPostureCases(t, "github-repo-no-required-review", repoAsset, []postureCase{
		{"no review required, no bypass", base, true},
		{"review required", with(base, map[string]string{"review_required": "true"}), false},
		{"unknown review state", with(base, map[string]string{"review_required": "unknown"}), false},
		{"review key omitted", map[string]string{"archived": "false", "ruleset_bypass_actors": "0"}, false},
		{"a pull-request ruleset has bypass actors: reported by the bypass check", with(base, map[string]string{"ruleset_review_bypass_actors": "2"}), false},
		{"bypass actors only on an unrelated ruleset (deletion-only, admin bypass)", with(base, map[string]string{"ruleset_bypass_actors": "1"}), true},
		{"review bypass count not read", without(base, "ruleset_review_bypass_actors"), false},
		{"archived", with(base, map[string]string{"archived": "true"}), false},
	})
}

func without(m map[string]string, key string) map[string]string {
	out := maps.Clone(m)
	delete(out, key)
	return out
}

func TestGitHubRepoAdminsBypassReview(t *testing.T) {
	base := map[string]string{"review_required": "true", "review_source": "branch_protection", "review_admin_enforced": "false", "archived": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true"}
	runPostureCases(t, "github-repo-admins-bypass-review", repoAsset, []postureCase{
		{"classic rule, admins exempt", base, true},
		{"classic and ruleset both require it: the ruleset binds administrators", with(base, map[string]string{"review_source": "both"}), false},
		{"admins enforced", with(base, map[string]string{"review_admin_enforced": "true"}), false},
		{"admin enforcement unknown", with(base, map[string]string{"review_admin_enforced": "unknown"}), false},
		{"no required review: another check's finding", with(base, map[string]string{"review_required": "false"}), false},
		{"unknown review", with(base, map[string]string{"review_required": "unknown"}), false},
		{"admin key omitted", without(base, "review_admin_enforced"), false},
		{"archived", with(base, map[string]string{"archived": "true"}), false},
	})
}

func TestGitHubRepoStaleReviewsNotDismissed(t *testing.T) {
	base := map[string]string{"review_required": "true", "review_dismisses_stale": "false", "archived": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true"}
	runPostureCases(t, "github-repo-stale-reviews-not-dismissed", repoAsset, []postureCase{
		{"stale approvals kept", base, true},
		{"stale approvals dismissed", with(base, map[string]string{"review_dismisses_stale": "true"}), false},
		{"no required review", with(base, map[string]string{"review_required": "false"}), false},
		{"unknown review omits the key", map[string]string{"review_required": "unknown", "archived": "false"}, false},
		{"archived", with(base, map[string]string{"archived": "true"}), false},
	})
}

func TestGitHubRepoForcePushAllowed(t *testing.T) {
	read := map[string]string{"archived": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true", "ruleset_rule_types": "PULL_REQUEST"}
	runPostureCases(t, "github-repo-force-push-allowed", repoAsset, []postureCase{
		{"ruleset without non-fast-forward, no classic rule", with(read, map[string]string{"classic_allows_force_push": "true"}), true},
		{"classic rule allows force pushes", with(read, map[string]string{"branch_protection": "enabled", "classic_allows_force_push": "true"}), true},
		{"ruleset blocks force pushes", with(read, map[string]string{"classic_allows_force_push": "true", "ruleset_rule_types": "DELETION,NON_FAST_FORWARD"}), false},
		{"classic rule forbids force pushes", with(read, map[string]string{"branch_protection": "enabled", "classic_allows_force_push": "false"}), false},
		{"classic setting not returned", with(read, map[string]string{"branch_protection": "enabled"}), false},
		{"look-alike rule type", with(read, map[string]string{"classic_allows_force_push": "true", "ruleset_rule_types": "NON_FAST_FORWARD_X"}), true},
		{"rule list cut short: absence proves nothing", with(read, map[string]string{"classic_allows_force_push": "true", "ruleset_rules_complete": "false"}), false},
		{"rules unobserved", map[string]string{"archived": "false", "classic_allows_force_push": "true"}, false},
		{"archived", with(read, map[string]string{"classic_allows_force_push": "true", "archived": "true"}), false},
	})
}

func TestGitHubRepoRulesetBypassActors(t *testing.T) {
	base := map[string]string{"archived": "false", "ruleset_coverage": "observed", "ruleset_bypass_actors": "2"}
	runPostureCases(t, "github-repo-ruleset-bypass-actors", repoAsset, []postureCase{
		{"active ruleset with bypass actors", base, true},
		{"no bypass actors", with(base, map[string]string{"ruleset_bypass_actors": "0"}), false},
		{"bypass count unknown", with(base, map[string]string{"ruleset_bypass_actors": "unknown"}), false},
		{"bypass count omitted", without(base, "ruleset_bypass_actors"), false},
		{"rules unobserved", map[string]string{"archived": "false", "ruleset_bypass_actors": "2"}, false},
		{"archived", with(base, map[string]string{"archived": "true"}), false},
	})
}

func TestGitHubRepoNoRequiredStatusChecks(t *testing.T) {
	read := map[string]string{"archived": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true", "ruleset_rule_types": "PULL_REQUEST"}
	runPostureCases(t, "github-repo-no-required-status-checks", repoAsset, []postureCase{
		{"ruleset without status checks, no classic rule", with(read, map[string]string{"classic_requires_status_checks": "false"}), true},
		{"classic rule without status checks", with(read, map[string]string{"branch_protection": "enabled", "classic_requires_status_checks": "false"}), true},
		{"ruleset requires status checks", with(read, map[string]string{"classic_requires_status_checks": "false", "ruleset_rule_types": "REQUIRED_STATUS_CHECKS"}), false},
		{"required-workflows rule", with(read, map[string]string{"classic_requires_status_checks": "false", "ruleset_rule_types": "WORKFLOWS"}), false},
		{"classic rule requires status checks", with(read, map[string]string{"branch_protection": "enabled", "classic_requires_status_checks": "true"}), false},
		{"classic setting not returned", with(read, map[string]string{"branch_protection": "enabled"}), false},
		{"look-alike rule type", with(read, map[string]string{"classic_requires_status_checks": "false", "ruleset_rule_types": "REQUIRED_STATUS_CHECKS_X"}), true},
		{"rule list cut short", with(read, map[string]string{"classic_requires_status_checks": "false", "ruleset_rules_complete": "false"}), false},
		{"rules unobserved", map[string]string{"archived": "false", "classic_requires_status_checks": "false"}, false},
		{"archived", with(read, map[string]string{"classic_requires_status_checks": "false", "archived": "true"}), false},
	})
}

func TestGitHubAppThirdPartyAdminPermission(t *testing.T) {
	base := map[string]string{"coverage": "observed", "app_relationship": "third_party", "suspended": "false", "permissions": `{"metadata":"read","contents":"write"}`}
	runPostureCases(t, "github-app-third-party-admin-permission", installAsset, []postureCase{
		{"contents write", base, true},
		{"administration write", with(base, map[string]string{"permissions": `{"administration":"write"}`}), true},
		{"workflows write", with(base, map[string]string{"permissions": `{"workflows":"write"}`}), true},
		{"secrets admin level", with(base, map[string]string{"permissions": `{"secrets":"admin"}`}), true},
		{"organization administration write", with(base, map[string]string{"permissions": `{"organization_administration":"write"}`}), true},
		{"organization secrets write", with(base, map[string]string{"permissions": `{"organization_secrets":"write"}`}), true},
		{"environments write", with(base, map[string]string{"permissions": `{"environments":"write"}`}), true},
		{"self-hosted runners write", with(base, map[string]string{"permissions": `{"organization_self_hosted_runners":"write"}`}), true},
		{"members write", with(base, map[string]string{"permissions": `{"members":"write"}`}), true},
		{"organization hooks write", with(base, map[string]string{"permissions": `{"organization_hooks":"write"}`}), true},
		{"repository hooks write", with(base, map[string]string{"permissions": `{"repository_hooks":"write"}`}), true},
		{"row kept from an earlier sweep", with(base, map[string]string{"coverage": "unknown"}), false},
		{"read-only on the same permissions", with(base, map[string]string{"permissions": `{"contents":"read","administration":"read","secrets":"read","workflows":"read"}`}), false},
		{"write on an unrelated permission", with(base, map[string]string{"permissions": `{"issues":"write","pull_requests":"write"}`}), false},
		{"look-alike permission name", with(base, map[string]string{"permissions": `{"contents_extra":"write"}`}), false},
		{"own App", with(base, map[string]string{"app_relationship": "own"}), false},
		{"first-party App", with(base, map[string]string{"app_relationship": "first_party"}), false},
		{"enterprise-owned App", with(base, map[string]string{"app_relationship": "enterprise_owned"}), false},
		{"relationship unknown", with(base, map[string]string{"app_relationship": "unknown"}), false},
		{"suspended installation", with(base, map[string]string{"suspended": "true"}), false},
		{"permissions unread", with(base, map[string]string{"permissions": "unknown"}), false},
		{"permissions null", with(base, map[string]string{"permissions": "null"}), false},
		{"permissions key omitted", without(base, "permissions"), false},
	})
}

func TestGitHubAppAllReposWrite(t *testing.T) {
	base := map[string]string{"coverage": "observed", "app_relationship": "third_party", "suspended": "false", "repository_selection": "all", "permissions": `{"issues":"write"}`}
	runPostureCases(t, "github-app-all-repos-write", installAsset, []postureCase{
		{"all repositories with a write permission", base, true},
		{"row kept from an earlier sweep", with(base, map[string]string{"coverage": "unknown"}), false},
		{"selected repositories", with(base, map[string]string{"repository_selection": "selected"}), false},
		{"selection not returned", with(base, map[string]string{"repository_selection": ""}), false},
		{"read-only", with(base, map[string]string{"permissions": `{"issues":"read","metadata":"read"}`}), false},
		{"own App", with(base, map[string]string{"app_relationship": "own"}), false},
		{"first-party App", with(base, map[string]string{"app_relationship": "first_party"}), false},
		{"relationship unknown", with(base, map[string]string{"app_relationship": "unknown"}), false},
		{"suspended installation", with(base, map[string]string{"suspended": "true"}), false},
		{"permissions unread", with(base, map[string]string{"permissions": "unknown"}), false},
		{"permissions key omitted", without(base, "permissions"), false},
	})
}

func TestGitHubAppSuspendedInstalled(t *testing.T) {
	base := map[string]string{"coverage": "observed", "app_relationship": "third_party", "suspended": "true"}
	runPostureCases(t, "github-app-suspended-installed", installAsset, []postureCase{
		{"suspended third-party App", base, true},
		{"row kept from an earlier sweep", with(base, map[string]string{"coverage": "unknown"}), false},
		{"active installation", with(base, map[string]string{"suspended": "false"}), false},
		{"own App", with(base, map[string]string{"app_relationship": "own"}), false},
		{"relationship unknown", with(base, map[string]string{"app_relationship": "unknown"}), false},
		{"suspension key omitted", without(base, "suspended"), false},
	})
}

// Each new check is evaluable only on evidence the collector wrote: an absent
// key must keep an open finding open instead of closing it as fixed.
func TestGitHubPostureChecksAbsentEvidenceIsNotEvaluable(t *testing.T) {
	for id, a := range map[string]asset.Asset{
		"github-repo-no-required-review":          repoAsset(map[string]string{"archived": "false"}),
		"github-repo-admins-bypass-review":        repoAsset(map[string]string{"archived": "false"}),
		"github-repo-stale-reviews-not-dismissed": repoAsset(map[string]string{"archived": "false"}),
		"github-repo-force-push-allowed":          repoAsset(map[string]string{"archived": "false"}),
		"github-repo-ruleset-bypass-actors":       repoAsset(map[string]string{"archived": "false"}),
		"github-repo-no-required-status-checks":   repoAsset(map[string]string{"archived": "false"}),
		"github-app-third-party-admin-permission": installAsset(map[string]string{"app_relationship": "third_party", "suspended": "false"}),
		"github-app-all-repos-write":              installAsset(map[string]string{"app_relationship": "third_party", "suspended": "false", "repository_selection": "all"}),
	} {
		c, ok := Default().ByID(id)
		require.Truef(t, ok, "%s must be registered", id)
		require.Falsef(t, c.Violates(a), "%s: no evidence, no finding", id)
		require.Falsef(t, c.Evaluable(a), "%s: absent evidence must not read as clean", id)
	}
}

// A present but unknown value, a cut-short rule list and a row kept from an
// earlier sweep are not observations: the silence they give must not close an
// open finding as fixed.
func TestGitHubPostureChecksUnsettledEvidenceIsNotEvaluable(t *testing.T) {
	cut := map[string]string{"archived": "false", "classic_allows_force_push": "true", "classic_requires_status_checks": "false", "ruleset_coverage": "observed", "ruleset_rule_types": "PULL_REQUEST", "ruleset_rules_complete": "false", "ruleset_bypass_actors": "0", "ruleset_review_bypass_actors": "0"}
	kept := map[string]string{"coverage": "unknown", "app_relationship": "third_party", "suspended": "false", "repository_selection": "all", "permissions": `{"administration":"write"}`}
	for _, tc := range []struct {
		name, id  string
		build     func(map[string]string) asset.Asset
		meta      map[string]string
		evaluable bool
	}{
		{"review state unknown", "github-repo-no-required-review", repoAsset, map[string]string{"review_required": "unknown", "archived": "false", "ruleset_review_bypass_actors": "0"}, false},
		{"review state known", "github-repo-no-required-review", repoAsset, map[string]string{"review_required": "true", "archived": "false", "ruleset_review_bypass_actors": "0"}, true},
		{"stale: review state unknown", "github-repo-stale-reviews-not-dismissed", repoAsset, map[string]string{"review_required": "unknown", "review_dismisses_stale": "false", "archived": "false"}, false},
		{"admins: review state unknown", "github-repo-admins-bypass-review", repoAsset, map[string]string{"review_required": "unknown", "review_source": "branch_protection", "review_admin_enforced": "false", "archived": "false"}, false},
		{"admins: enforcement unknown", "github-repo-admins-bypass-review", repoAsset, map[string]string{"review_required": "true", "review_source": "branch_protection", "review_admin_enforced": "unknown", "archived": "false"}, false},
		{"admins: enforcement known", "github-repo-admins-bypass-review", repoAsset, map[string]string{"review_required": "true", "review_source": "branch_protection", "review_admin_enforced": "true", "archived": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true"}, true},
		{"force push: cut-short list", "github-repo-force-push-allowed", repoAsset, cut, false},
		{"force push: cut-short list that shows the rule", "github-repo-force-push-allowed", repoAsset, with(cut, map[string]string{"ruleset_rule_types": "NON_FAST_FORWARD"}), true},
		{"status checks: cut-short list", "github-repo-no-required-status-checks", repoAsset, cut, false},
		{"status checks: cut-short list that shows the rule", "github-repo-no-required-status-checks", repoAsset, with(cut, map[string]string{"ruleset_rule_types": "WORKFLOWS"}), true},
		{"bypass actors: cut-short list", "github-repo-ruleset-bypass-actors", repoAsset, cut, false},
		{"bypass actors: cut-short list that shows a bypass actor", "github-repo-ruleset-bypass-actors", repoAsset, with(cut, map[string]string{"ruleset_bypass_actors": "1"}), true},
		{"admin permission: row kept from an earlier sweep", "github-app-third-party-admin-permission", installAsset, kept, false},
		{"all repos write: row kept from an earlier sweep", "github-app-all-repos-write", installAsset, kept, false},
		{"suspended: row kept from an earlier sweep", "github-app-suspended-installed", installAsset, with(kept, map[string]string{"suspended": "true"}), false},
		{"admin permission: owner unknown", "github-app-third-party-admin-permission", installAsset, with(kept, map[string]string{"coverage": "observed", "app_relationship": "unknown"}), false},
		{"admin permission: observed and clean", "github-app-third-party-admin-permission", installAsset, with(kept, map[string]string{"coverage": "observed", "permissions": `{"issues":"read"}`}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := Default().ByID(tc.id)
			require.True(t, ok)
			a := tc.build(tc.meta)
			require.Equal(t, tc.evaluable, c.Evaluable(a))
			if !tc.evaluable {
				require.False(t, c.Violates(a), "evidence that is not settled must not fire either")
			}
		})
	}
}

// A review state the collector could not classify, or a rule list cut short
// beside a classic rule, must neither raise nor close a review finding.
func TestGitHubReviewChecksSettleOnlyOnReadRules(t *testing.T) {
	classicNoAdmin := map[string]string{"archived": "false", "review_required": "true", "review_source": "branch_protection", "review_admin_enforced": "false", "review_dismisses_stale": "false", "ruleset_coverage": "observed", "ruleset_rules_complete": "true"}
	cases := []struct {
		name      string
		id        string
		meta      map[string]string
		violates  bool
		evaluable bool
	}{
		{"admins: classic rule deleted, no review anywhere", "github-repo-admins-bypass-review", map[string]string{"archived": "false", "review_required": "false", "review_admin_enforced": "unknown", "ruleset_coverage": "observed", "ruleset_rules_complete": "true"}, false, true},
		{"admins: no review and the rules were not classified (nil ruleset)", "github-repo-admins-bypass-review", map[string]string{"archived": "false", "review_required": "false", "review_admin_enforced": "unknown"}, false, false},
		{"stale: no review and the rules were not classified (nil ruleset)", "github-repo-stale-reviews-not-dismissed", map[string]string{"archived": "false", "review_required": "false"}, false, false},
		{"no-required-review: rules not classified (nil ruleset)", "github-repo-no-required-review", map[string]string{"archived": "false", "review_required": "false", "ruleset_review_bypass_actors": "0"}, false, false},
		{"admins: classic review, complete list", "github-repo-admins-bypass-review", classicNoAdmin, true, true},
		{"admins: classic review, list cut short with a DELETION rule", "github-repo-admins-bypass-review", with(classicNoAdmin, map[string]string{"ruleset_rules_complete": "false", "ruleset_rule_types": "DELETION"}), false, false},
		{"admins: classic review, 20 evaluate-only rules cut short", "github-repo-admins-bypass-review", with(classicNoAdmin, map[string]string{"ruleset_rules_complete": "false", "ruleset_rule_types": ""}), false, false},
		{"stale: classic review, complete list", "github-repo-stale-reviews-not-dismissed", classicNoAdmin, true, true},
		{"stale: classic review, list cut short", "github-repo-stale-reviews-not-dismissed", with(classicNoAdmin, map[string]string{"ruleset_rules_complete": "false", "ruleset_rule_types": "DELETION"}), false, false},
		{"stale: list cut short but dismissal seen", "github-repo-stale-reviews-not-dismissed", with(classicNoAdmin, map[string]string{"ruleset_rules_complete": "false", "review_dismisses_stale": "true"}), false, true},
		{"admins: list cut short but a ruleset review rule decides", "github-repo-admins-bypass-review", with(classicNoAdmin, map[string]string{"ruleset_rules_complete": "false", "review_source": "both"}), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := Default().ByID(tc.id)
			require.True(t, ok)
			a := repoAsset(tc.meta)
			require.Equal(t, tc.violates, c.Violates(a))
			require.Equal(t, tc.evaluable, c.Evaluable(a))
		})
	}
}

// An active pull-request rule whose parameters were not returned leaves the
// rules unobserved: no keys are written, so the check neither fires nor closes.
func TestGitHubNoRequiredReview_UnreadPullRequestParametersIsNotEvaluable(t *testing.T) {
	c, _ := Default().ByID("github-repo-no-required-review")
	a := repoAsset(map[string]string{"archived": "false", "review_required": "unknown"})
	require.False(t, c.Violates(a))
	require.False(t, c.Evaluable(a))
}
