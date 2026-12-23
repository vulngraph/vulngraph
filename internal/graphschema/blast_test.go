package graphschema

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlastUnwalkedReason(t *testing.T) {
	cases := []struct {
		assetType string
		walked    bool
	}{
		{"package", false},       // Package: no loaded rel touches it
		{"elastic_ip", false},    // Asset label, but no association edge is modelled
		{"subnet", false},        // Subnet: no loaded rel reaches it
		{"cloud_account", false}, // CloudAccount: only ever a rel destination
		{"data_class", false},    // DataClass: a sentinel destination
		{"ec2_instance", true},
		{"s3_bucket", true},
		{"iam_role", true},
		{"k8s_pod", true},
		{"github_repo", true},
		{"some_new_type", true}, // unknown types load as Asset, which is walked
	}
	for _, c := range cases {
		t.Run(c.assetType, func(t *testing.T) {
			why := BlastUnwalkedReason(c.assetType)
			if c.walked {
				assert.Empty(t, why)
			} else {
				assert.NotEmpty(t, why)
			}
		})
	}
}

// A declared unmodelled type must be one the label derivation would call
// walked; otherwise the entry is redundant and hides the derived reason.
func TestBlastUnmodeledTypesAreOnWalkedLabels(t *testing.T) {
	for typ := range blastUnmodeledTypes {
		assert.True(t, attackExitLabels[LabelForAssetType(typ)], typ)
	}
}

func TestLabelForAssetTypeMatchesNodeLabels(t *testing.T) {
	assert.Equal(t, NodePackage, LabelForAssetType("package"))
	assert.Equal(t, NodeIamRole, LabelForAssetType("gcp_service_account"))
	assert.Equal(t, NodeAsset, LabelForAssetType("elastic_ip"))
}

func TestSentinelNodeTypes(t *testing.T) {
	for _, typ := range []string{"internet", "secret_wildcard", "data_class"} {
		assert.True(t, IsSentinelNodeType(typ), typ)
	}
	assert.False(t, IsSentinelNodeType("ec2_instance"))
	assert.False(t, IsSentinelNodeType(""))
}
