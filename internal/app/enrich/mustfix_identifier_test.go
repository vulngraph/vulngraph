package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The live shape: 4 of the 10 Urgent rows were the identifier half of a
// credential pair, an OAuth client ID and three access key IDs, each graded
// must_fix as "credential exposed in a public repository". An identifier
// authenticates nothing without its secret, and each paired secret was
// already its own must_fix row, so Urgent counted every leak twice and
// called a client ID a leaked credential. An identifier is contained and
// floored into reasoning, like any key known not to work; its secret half
// keeps the urgent grade.
func TestGHASSecrets_IdentifiersAreNotCredentials(t *testing.T) {
	public := asset.Asset{Metadata: map[string]string{"visibility": "public"}}
	for _, id := range []string{
		"google_oauth_client_id",
		"aws_access_key_id",
		"google_cloud_storage_user_access_key_id",
		"google_cloud_storage_service_account_access_key_id",
	} {
		t.Run(id, func(t *testing.T) {
			f := ghasSecretFinding(id)
			f.Severity = finding.SeverityHigh
			class, reason := assessGHASSecretsMustFix(f, public)
			require.Equal(t, MustFixContained, class)
			require.Contains(t, reason, "credential identifier exposed in a public repository")
			require.Equal(t, ThresholdPipeline, signalFloor(f), "into reasoning, not straight to actionable")
		})
	}
	for _, secret := range []string{"aws_secret_access_key", "google_oauth_client_secret", "google_cloud_storage_user_secret"} {
		t.Run(secret, func(t *testing.T) {
			f := ghasSecretFinding(secret)
			f.Severity = finding.SeverityHigh
			class, _ := assessGHASSecretsMustFix(f, public)
			require.Equal(t, MustFix, class, "the secret half is still the leaked credential")
			require.Equal(t, ThresholdHigh, signalFloor(f))
		})
	}
}
