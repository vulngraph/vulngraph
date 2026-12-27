package checks

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// aws-s3-mfa-delete-disabled is titled "versioning is enabled", so it fires
// only on Enabled. A Suspended bucket is aws-s3-no-versioning's finding alone
// (the CIS 3.1.x mapping), and unread versioning or MFA Delete fires neither.
func TestAWSS3MFADeleteDisabled_VersioningStates(t *testing.T) {
	for _, tc := range []struct {
		name         string
		meta         map[string]string
		mfa, noVersn bool
	}{
		{"enabled, MFA Delete disabled", map[string]string{"versioning": "enabled", "mfa_delete": "Disabled"}, true, false},
		{"Enabled, compared case-insensitively", map[string]string{"versioning": "Enabled", "mfa_delete": "Disabled"}, true, false},
		{"enabled, MFA Delete enabled", map[string]string{"versioning": "enabled", "mfa_delete": "Enabled"}, false, false},
		{"suspended", map[string]string{"versioning": "suspended", "mfa_delete": "Disabled"}, false, true},
		{"never enabled", map[string]string{"versioning": "disabled", "mfa_delete": "Disabled"}, false, true},
		{"enabled, MFA Delete unread", map[string]string{"versioning": "enabled"}, false, false},
		{"versioning unread", map[string]string{"mfa_delete": "Disabled"}, false, false},
		{"nothing read", map[string]string{}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := asset.Asset{Type: "s3_bucket", Provider: asset.ProviderAWS, Metadata: tc.meta}
			require.Equal(t, tc.mfa, awsS3MFADeleteDisabled.Violates(a), "aws-s3-mfa-delete-disabled")
			require.Equal(t, tc.noVersn, awsS3NoVersioning.Violates(a), "aws-s3-no-versioning")
		})
	}
}
