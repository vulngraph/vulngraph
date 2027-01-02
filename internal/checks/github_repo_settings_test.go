package checks

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitHubRepoSettingsChecks(t *testing.T) {
	live := map[string]string{"archived": "false"}
	for _, tc := range []struct {
		id, key string
		fires   []string // values of key that fire
		clean   []string // values that settle the check clean
	}{
		{"github-repo-no-secret-scanning", "secret_scanning", []string{"disabled"}, []string{"enabled"}},
		{"github-repo-no-push-protection", "secret_scanning_push_protection", []string{"disabled"}, []string{"enabled"}},
		{"github-repo-no-dependabot-alerts", "dependabot_alerts", []string{"disabled"}, []string{"enabled"}},
		{"github-repo-write-deploy-key", "deploy_keys_write", []string{"1", "3"}, []string{"0"}},
		{"github-repo-no-security-policy", "has_security_policy", []string{"false"}, []string{"true"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			c, ok := Default().ByID(tc.id)
			require.True(t, ok)
			require.Contains(t, c.RequiredKeys, tc.key)
			require.Nil(t, c.Conclusive)
			require.Nil(t, c.Settles)
			for _, v := range tc.fires {
				a := repoAsset(with(live, map[string]string{tc.key: v}))
				require.Truef(t, c.Violates(a), "%s=%s", tc.key, v)
				require.True(t, c.Evaluable(a))
			}
			for _, v := range tc.clean {
				a := repoAsset(with(live, map[string]string{tc.key: v}))
				require.Falsef(t, c.Violates(a), "%s=%s", tc.key, v)
				require.True(t, c.Evaluable(a))
			}
			// A key that was not written is unknown: no finding, and nothing closes one.
			unread := repoAsset(live)
			require.False(t, c.Violates(unread))
			require.False(t, c.Evaluable(unread))
			// A written value that is none of the observations is not read as the gap.
			for _, v := range []string{"", "unknown", "null"} {
				require.Falsef(t, c.Violates(repoAsset(with(live, map[string]string{tc.key: v}))), "%q", v)
			}
			archived := repoAsset(map[string]string{"archived": "true", tc.key: tc.fires[0]})
			require.False(t, c.Violates(archived))
			require.True(t, c.Evaluable(archived), "an archived repository settles clean")
		})
	}
}

func TestGitHubRepoSettingsChecksIgnoreOtherAssetsAndPublicVisibility(t *testing.T) {
	c, _ := Default().ByID("github-repo-no-secret-scanning")
	require.Equal(t, "github_repo", c.AssetType)
	public := repoAsset(map[string]string{"archived": "false", "visibility": "public", "secret_scanning": "disabled"})
	require.True(t, c.Violates(public), "public repositories are not excluded")
}

func TestGitHubWriteDeployKeyCheckIgnoresAnUnobservedCount(t *testing.T) {
	c, _ := Default().ByID("github-repo-write-deploy-key")
	for _, count := range []string{"", "unknown", "-1", "x"} {
		meta := map[string]string{"archived": "false"}
		if count != "" {
			meta["deploy_keys_write"] = count
		}
		a := repoAsset(meta)
		require.Falsef(t, c.Violates(a), "%q", count)
		if count == "" {
			require.False(t, c.Evaluable(a), "an omitted count must not close a finding")
		}
	}
}

func TestDeployKeyRemediationStartsWithFix(t *testing.T) {
	c, ok := Default().ByID("github-repo-write-deploy-key")
	require.True(t, ok)
	require.True(t, strings.HasPrefix(c.Remediation, "Delete the write-enabled deploy key"))
}
