package compliance

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// TestCompute_UnassessedChecksSayWhatIsMissing: a control that cannot pass
// names, per check, what is missing: no asset of the type, the evidence keys a
// live asset lacks, or a stale cloud, so a person knows what to fix.
func TestCompute_UnassessedChecksSayWhatIsMissing(t *testing.T) {
	full := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}
	blind := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{"public": "false", "bpa_all_enabled": "true"}}
	reasons := func(samples []asset.Asset, conns *fakeConnectors) map[string]UnassessedCheck {
		t.Helper()
		cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, checks.Default(), conns).Compute(context.Background())
		require.NoError(t, err)
		out := map[string]UnassessedCheck{}
		for _, u := range statusOf(t, cov, "CIS-AWS-2.1").UnassessedChecks {
			out[u.CheckID] = u
		}
		return out
	}

	require.Empty(t, reasons([]asset.Asset{full}, freshAWS()), "a passing control has nothing missing")

	got := reasons([]asset.Asset{blind}, freshAWS())
	require.NotContains(t, got, "aws-s3-public-bucket", "the check that read its evidence is not listed")
	require.Equal(t, GapMissingEvidence, got["aws-s3-public-read"].Reason)
	require.Equal(t, "s3_bucket", got["aws-s3-public-read"].ResourceType)
	require.NotEmpty(t, got["aws-s3-public-read"].EvidenceKeys)

	got = reasons(nil, freshAWS())
	require.Equal(t, GapNoAssets, got["aws-s3-public-bucket"].Reason)
	require.Empty(t, got["aws-s3-public-bucket"].EvidenceKeys)

	partial := conn(connector.TypeAWS, &syncedAt)
	partial.PartialStreak, partial.SyncError = 5, "bedrock agentcore service not fully read (il-central-1): access denied"
	got = reasons([]asset.Asset{full}, &fakeConnectors{conns: []connector.Connector{partial}})
	require.Equal(t, GapStaleCloud, got["aws-s3-public-bucket"].Reason)
	require.Equal(t, "aws", got["aws-s3-public-bucket"].Cloud)

	ce := cloudEvidence([]connector.Connector{partial}, map[string]bool{"aws": true}, time.Now())
	require.Equal(t, partial.SyncError, ce["aws"].StaleConnectors[0].Note, "a stale connector says what it could not read")
}
