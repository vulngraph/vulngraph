package checks

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestGitHubOIDCChecks(t *testing.T) {
	keys := []string{"github_oidc_unscoped_subject", "github_oidc_wildcard_repo", "github_oidc_wildcard_ref", "github_oidc_missing_aud"}
	for i, c := range awsIAMGitHubOIDCChecks() {
		t.Run(c.ID, func(t *testing.T) {
			registered, ok := Default().ByID(c.ID)
			require.True(t, ok)
			require.Contains(t, registered.RequiredKeys, keys[i])
			require.False(t, registered.Evaluable(asset.Asset{}))
			require.True(t, registered.Evaluable(asset.Asset{Metadata: map[string]string{keys[i]: "false"}}))
			require.False(t, c.Violates(asset.Asset{}))
			require.False(t, c.Violates(asset.Asset{Metadata: map[string]string{keys[i]: "false"}}))
			require.True(t, c.Violates(asset.Asset{Metadata: map[string]string{keys[i]: "true"}}))
		})
	}
}
