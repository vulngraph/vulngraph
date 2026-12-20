package checks

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func orgAsset(meta map[string]string) asset.Asset {
	return asset.Asset{ID: "github:https://api.github.com:org:acme", Type: "github_org", Provider: asset.ProviderGitHub, Metadata: meta}
}

func patAsset(meta map[string]string) asset.Asset {
	return asset.Asset{ID: "github:https://api.github.com:pat:acme:1", Type: "github_pat", Provider: asset.ProviderGitHub, Metadata: meta}
}

// Each org and token check fires on one value, settles clean on a safe value,
// and is neither firing nor evaluable when its key is absent: an unread setting
// can never close a finding.
func TestGitHubOrgAndPATChecks(t *testing.T) {
	for _, tc := range []struct {
		id, key  string
		gap      []string
		clean    []string
		build    func(map[string]string) asset.Asset
		severity finding.Severity
	}{
		{"github-org-2fa-not-required", "two_factor_required", []string{"false"}, []string{"true"}, orgAsset, finding.SeverityHigh},
		{"github-org-default-permission-write", "default_repo_permission", []string{"write", "admin"}, []string{"read", "none"}, orgAsset, finding.SeverityMedium},
		{"github-org-actions-allow-all", "allowed_actions", []string{"all"}, []string{"selected", "local_only"}, orgAsset, finding.SeverityLow},
		{"github-org-default-token-write", "default_workflow_permissions", []string{"write"}, []string{"read"}, orgAsset, finding.SeverityMedium},
		{"github-org-actions-can-approve-prs", "can_approve_prs", []string{"true"}, []string{"false"}, orgAsset, finding.SeverityMedium},
		{"github-org-secret-broad-visibility", "secrets_broad_visibility", []string{"true"}, []string{"false"}, orgAsset, finding.SeverityMedium},
		{"github-org-secret-stale", "secrets_stale", []string{"true"}, []string{"false"}, orgAsset, finding.SeverityLow},
		{"github-pat-no-expiry", "no_expiry", []string{"true"}, []string{"false"}, patAsset, finding.SeverityMedium},
		{"github-pat-all-repos", "all_repos", []string{"true"}, []string{"false"}, patAsset, finding.SeverityMedium},
		{"github-pat-admin-scope", "admin_scope", []string{"true"}, []string{"false"}, patAsset, finding.SeverityHigh},
		{"github-pat-stale", "stale", []string{"true"}, []string{"false"}, patAsset, finding.SeverityLow},
	} {
		t.Run(tc.id, func(t *testing.T) {
			c, ok := Default().ByID(tc.id)
			require.True(t, ok)
			require.Equal(t, tc.severity, c.Severity)
			require.Equal(t, asset.ProviderGitHub, c.Provider)
			require.Equal(t, tc.build(nil).Type, c.AssetType)
			require.Equal(t, []string{tc.key}, c.RequiredKeys)

			for _, v := range tc.gap {
				a := tc.build(map[string]string{tc.key: v})
				require.True(t, c.Violates(a), v)
				require.True(t, c.Evaluable(a), v)
			}
			for _, v := range tc.clean {
				a := tc.build(map[string]string{tc.key: v})
				require.False(t, c.Violates(a), v)
				require.True(t, c.Evaluable(a), v)
			}
			require.False(t, c.Violates(tc.build(map[string]string{tc.key: "triage"})), "an unrecognised value is not a gap")
			for _, meta := range []map[string]string{{"missing_permissions": `["organization_administration"]`}, {}} {
				a := tc.build(meta)
				require.False(t, c.Violates(a), "%v", meta)
				require.False(t, c.Evaluable(a), "%v: an unread setting must not close a finding", meta)
			}
		})
	}
}
