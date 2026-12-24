package graphstore

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// TestAssetPublicTier grades each collector's encoding. public is asserted
// beside the tier because the PUBLIC badge reads it and the DSPM tiers read
// public_tier: the two must agree on every row.
func TestAssetPublicTier(t *testing.T) {
	tests := []struct {
		name       string
		meta       map[string]string
		want       int32
		wantPublic int32
	}{
		{"not public", map[string]string{"public": "false"}, publicTierNone, 0},
		{"no metadata", map[string]string{}, publicTierNone, 0},
		{"s3 confirmed", map[string]string{"public": "true", "public_access": "confirmed"}, publicTierConfirmed, 1},
		{"s3 possible (no PAB)", map[string]string{"public": "true", "public_access": "possible"}, publicTierPossible, 1},
		{"s3 observed not public", map[string]string{"public": "false", "public_access": asset.PublicAccessNone}, publicTierNone, 0},
		{"rds publicly_accessible is network-only → possible", map[string]string{"publicly_accessible": "true", "public_access": "possible"}, publicTierPossible, 1},
		{"rds not publicly accessible", map[string]string{"publicly_accessible": "false"}, publicTierNone, 0},
		{"cloudsql public IP is possible", map[string]string{"public": "true", "public_access": "possible"}, publicTierPossible, 1},
		{"cloudsql private", map[string]string{"public": "false", "public_access": asset.PublicAccessNone}, publicTierNone, 0},
		{"lambda wildcard policy is confirmed", map[string]string{"public": "true", "public_access": "confirmed"}, publicTierConfirmed, 1},
		// GCS buckets, images and snapshots grade from their IAM policy:
		// confirmed for an allUsers or allAuthenticatedUsers binding.
		{"gcs allUsers binding", map[string]string{"public": "true", "public_access": "confirmed"}, publicTierConfirmed, 1},
		{"gcs without a public binding", map[string]string{"public": "false", "public_access": asset.PublicAccessNone}, publicTierNone, 0},
		{"gcs IAM unread", map[string]string{"public_access": PublicAccessUnknown}, publicTierUnknown, 0},
		// DynamoDB and Backup write only the tier from their resource policy.
		{"dynamodb public resource policy", map[string]string{"public_access": "confirmed"}, publicTierConfirmed, 1},
		{"dynamodb without a resource policy", map[string]string{"public_access": asset.PublicAccessNone}, publicTierNone, 0},
		{"dynamodb resource policy unread", map[string]string{"public_access": PublicAccessUnknown}, publicTierUnknown, 0},
		// EKS/GKE endpoints, MSK and others write possible without the flag.
		{"possible tier without the public flag", map[string]string{"public_access": "possible"}, publicTierPossible, 1},
		// With no tier key a legacy flag is unproven, never confirmed: this
		// shape is stale metadata from a collector that predates tier grading.
		{"legacy public without tier is unproven, not confirmed", map[string]string{"public": "true"}, publicTierPossible, 1},
		{"unrecognised tier value is unproven", map[string]string{"public": "true", "public_access": "banana"}, publicTierPossible, 1},
		// A collector that could not read the exposure config at all reports
		// unknown. That is a coverage gap, not an exposure — it must not be public
		// and must not be graded possible (which would badge AccessDenied S3
		// buckets as PUBLIC? in the UI).
		{"unreadable exposure config is unknown", map[string]string{"public": "false", "public_access": PublicAccessUnknown}, publicTierUnknown, 0},
		{"unknown wins over a stale public=true", map[string]string{"public": "true", "public_access": PublicAccessUnknown}, publicTierUnknown, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, assetPublicTier(asset.Asset{Metadata: tt.meta}))
			require.Equal(t, tt.wantPublic, assetPublic(asset.Asset{Metadata: tt.meta}))
		})
	}
}

// TestAssetPublicNeverPublicOnUnknown pins the pairing: whatever the tier says,
// an unobserved exposure config must not set the `public` column, because every
// "public sensitive data" query filters on it.
func TestAssetPublicNeverPublicOnUnknown(t *testing.T) {
	require.Equal(t, int32(0), assetPublic(asset.Asset{Metadata: map[string]string{
		"public": "true", "public_access": PublicAccessUnknown,
	}}), "an unreadable bucket must not be reported as public")
	require.Equal(t, int32(1), assetPublic(asset.Asset{Metadata: map[string]string{
		"public": "true", "public_access": asset.PublicAccessConfirmed,
	}}))
}

// TestPublicAccessUnknownLiteral pins the wire value shared with the collectors
// and the posture checks. graphstore imports neither, so each holds its own
// publicAccessUnknown; this test reads every copy.
func TestPublicAccessUnknownLiteral(t *testing.T) {
	require.Equal(t, "unknown", PublicAccessUnknown)
	require.NotEqual(t, asset.PublicAccessNone, PublicAccessUnknown,
		"unknown (not observed) and none (observed, nothing public) must stay distinct")
	for _, f := range []string{
		"../../collect/aws/s3.go", "../../collect/gcp/cloudsql.go", "../../collect/azure/helpers.go",
		"../../checks/checks.go",
	} {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		require.Contains(t, string(src), `const publicAccessUnknown = "`+PublicAccessUnknown+`"`, f)
	}
}

func TestAssetEncrypted(t *testing.T) {
	tests := []struct {
		name string
		meta map[string]string
		want int32
	}{
		// Observed negatives — the only shapes allowed to raise an alarm.
		{"s3 no default encryption", map[string]string{"encryption": ""}, encryptionUnencrypted},
		{"rds storage_encrypted=false", map[string]string{"storage_encrypted": "false"}, encryptionUnencrypted},
		// Observed positives.
		{"s3 SSE algorithm present", map[string]string{"encryption": "AES256"}, encryptionEncrypted},
		{"s3 KMS", map[string]string{"encryption": "aws:kms"}, encryptionEncrypted},
		{"rds storage_encrypted=true", map[string]string{"storage_encrypted": "true"}, encryptionEncrypted},
		// The floor. Graded encrypted, these would make the unencrypted count
		// cover only the two store types whose key is read.
		{"no metadata at all", map[string]string{}, encryptionUnknown},
		{"gcs bucket (key never collected)", map[string]string{"public": "false"}, encryptionUnknown},
		{"s3 bucket whose GetBucketEncryption failed", map[string]string{"public": "false", "website": ""}, encryptionUnknown},
		{"rds instance with no storage_encrypted key", map[string]string{"publicly_accessible": "true"}, encryptionUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, assetEncrypted(tt.meta))
		})
	}
}

// TestAssetEncryptedUnknownIsNotAnAlarm is the regression guard for both
// directions of the error: an unobserved store must not be counted as
// unencrypted (a false alarm on every unobserved store) and must not be counted as
// encrypted (which would make the tile a floor over 2 of 9 store types).
func TestAssetEncryptedUnknownIsNotAnAlarm(t *testing.T) {
	got := assetEncrypted(map[string]string{})
	require.NotEqual(t, encryptionUnencrypted, got, "unknown must not read as unencrypted")
	require.NotEqual(t, encryptionEncrypted, got, "unknown must not read as encrypted")
}

// TestReadSignalsEncryptionTriState guards the wire form of Asset.encrypted:
// readSignals used to fold it into a bool with `!= 0`, so every unknown (2) store
// was served as encrypted on /api/graph/cypher, /api/dspm/stores and MCP.
func TestReadSignalsEncryptionTriState(t *testing.T) {
	tests := []struct {
		name  string
		props map[string]any
		want  string
	}{
		{"0 is observed unencrypted", map[string]any{"encrypted": int64(0)}, explore.EncryptionUnencrypted},
		{"1 is observed encrypted", map[string]any{"encrypted": int64(1)}, explore.EncryptionEncrypted},
		{"2 is unknown", map[string]any{"encrypted": int64(2)}, explore.EncryptionUnknown},
		{"int32 0 is observed unencrypted", map[string]any{"encrypted": int32(0)}, explore.EncryptionUnencrypted},
		{"int32 1 is observed encrypted", map[string]any{"encrypted": int32(1)}, explore.EncryptionEncrypted},
		{"int32 2 is unknown", map[string]any{"encrypted": int32(2)}, explore.EncryptionUnknown},
		{"NULL is unknown, not the unencrypted alarm", map[string]any{"encrypted": nil}, explore.EncryptionUnknown},
		{"out-of-domain value is unknown", map[string]any{"encrypted": int64(7)}, explore.EncryptionUnknown},
		{"label without the column carries no state", map[string]any{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var n explore.Node
			readSignals(&n, tt.props)
			require.Equal(t, tt.want, n.Encryption)
		})
	}
}

// A security group's public tier grades its ingress by the AWS rules, and only
// for AWS: an Azure NSG that allows SSH from * must not read 0 (a false clean),
// and one whose 0.0.0.0/0 rule is a deny must not read 1. Both are unknown.
func TestSecurityGroupPublicTier(t *testing.T) {
	group := func(provider asset.Provider, ingress string) asset.Asset {
		return asset.Asset{ID: "sg", Type: "security_group", Provider: provider, Metadata: map[string]string{"ingress": ingress}}
	}
	sshOpen := `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`
	for name, tc := range map[string]struct {
		a    asset.Asset
		want int32
	}{
		"aws ssh open":            {group(asset.ProviderAWS, sshOpen), publicTierPossible},
		"aws https only":          {group(asset.ProviderAWS, `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`), publicTierNone},
		"aws ingress unread":      {group(asset.ProviderAWS, ""), publicTierUnknown},
		"aws no rules":            {asset.Asset{Type: "security_group", Provider: asset.ProviderAWS, Metadata: map[string]string{"ingress_rules": "0"}}, publicTierNone},
		"azure nsg ssh from *":    {group(asset.ProviderAzure, `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["*"],"access":"allow"}]`), publicTierUnknown},
		"azure nsg deny world 22": {group(asset.ProviderAzure, `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"],"access":"deny"}]`), publicTierUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, assetPublicTier(tc.a))
		})
	}
	nsg := group(asset.ProviderAzure, sshOpen)
	require.False(t, worldOpenGroup(nsg), "an NSG is not kept as a world-open AWS group")
}
