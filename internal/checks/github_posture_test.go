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

func without(m map[string]string, key string) map[string]string {
	out := maps.Clone(m)
	delete(out, key)
	return out
}

// Each derived-key check fires on "true" only. "false" is an observation that
// settles the check clean, and an omitted key is unknown: neither fires, and
// the omitted one is not evaluable, so it can never close a finding.
func TestGitHubDerivedKeyChecks(t *testing.T) {
	for _, tc := range []struct {
		id, key string
		build   func(map[string]string) asset.Asset
	}{
		{"github-repo-no-required-review", "review_missing", repoAsset},
		{"github-repo-admins-bypass-review", "review_admins_exempt", repoAsset},
		{"github-repo-stale-reviews-not-dismissed", "review_stale_kept", repoAsset},
		{"github-repo-force-push-allowed", "force_push_allowed", repoAsset},
		{"github-repo-ruleset-bypass-actors", "ruleset_bypass_present", repoAsset},
		{"github-repo-no-required-status-checks", "status_checks_missing", repoAsset},
		{"github-app-third-party-admin-permission", "third_party_high_risk_write", installAsset},
		{"github-app-all-repos-write", "third_party_all_repos_write", installAsset},
		{"github-app-suspended-installed", "third_party_suspended", installAsset},
	} {
		t.Run(tc.id, func(t *testing.T) {
			c, ok := Default().ByID(tc.id)
			require.True(t, ok)
			require.Contains(t, c.RequiredKeys, tc.key)

			gap := tc.build(map[string]string{"archived": "false", tc.key: "true"})
			require.True(t, c.Violates(gap))
			require.True(t, c.Evaluable(gap))

			clean := tc.build(map[string]string{"archived": "false", tc.key: "false"})
			require.False(t, c.Violates(clean))
			require.True(t, c.Evaluable(clean))

			for _, unsettled := range []map[string]string{{"archived": "false"}, {}} {
				a := tc.build(unsettled)
				require.False(t, c.Violates(a), "%v", unsettled)
				require.False(t, c.Evaluable(a), "%v: an unknown must not close a finding", unsettled)
			}
		})
	}
}

func TestGitHubRepoChecksIgnoreArchivedRepositories(t *testing.T) {
	for id, key := range map[string]string{
		"github-repo-no-required-review": "review_missing", "github-repo-admins-bypass-review": "review_admins_exempt",
		"github-repo-stale-reviews-not-dismissed": "review_stale_kept", "github-repo-force-push-allowed": "force_push_allowed",
		"github-repo-ruleset-bypass-actors": "ruleset_bypass_present", "github-repo-no-required-status-checks": "status_checks_missing",
	} {
		c, _ := Default().ByID(id)
		a := repoAsset(map[string]string{"archived": "true", key: "true"})
		require.False(t, c.Violates(a), id)
		require.True(t, c.Evaluable(a), "%s: an archived repo settles clean, closing an open finding", id)
	}
}
