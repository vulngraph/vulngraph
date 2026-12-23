package graphschema

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlastUnwalkedReason(t *testing.T) {
	cases := []struct {
		assetType    string
		walked       bool // by the ClickHouse walk (every graph_edges type)
		engineWalked bool // by the graph engine walk (loaded rels)
	}{
		{"package", false, false},       // Package: no rel leads out of it
		{"subnet", false, false},        // Subnet: only ever a destination
		{"cloud_account", false, false}, // owns is not an attack step, so nothing leaves it
		{"data_class", false, false},    // a sentinel destination
		{"elastic_ip", false, false},    // no association edge is modelled
		{"iam_policy", false, false},    // only a destination of has_policy/allows_action
		{"dns_zone", false, false},      // only a destination of member_of_zone
		{"gcs_bucket", false, false},    // only an edge to a data-class sentinel
		{"s3_bucket", true, true},       // IaC ownership (defined_in) leads to its repo
		{"ec2_instance", true, true},
		{"iam_role", true, true},
		{"k8s_pod", true, true},
		{"github_repo", true, true},
		{"some_new_type", true, true}, // unknown types load as Asset, which is walked
	}
	for _, c := range cases {
		t.Run(c.assetType, func(t *testing.T) {
			assert.Equal(t, c.walked, BlastUnwalkedReason(c.assetType) == "", "clickhouse walk")
			assert.Equal(t, c.engineWalked, EngineBlastUnwalkedReason(c.assetType) == "", "engine walk")
		})
	}
}

// The engine follows a subset of the edges ClickHouse does, so a label the
// engine can leave ClickHouse can leave too.
func TestEngineExitLabelsAreWalkExitLabels(t *testing.T) {
	for l := range engineExitLabels {
		assert.True(t, walkExitLabels[l], l)
	}
}

// owns is ownership, not a step an attacker takes, so neither walk follows it.
func TestOwnsIsNotAnAttackEdge(t *testing.T) {
	assert.Equal(t, DirNone, AttackDirection("owns"))
	assert.False(t, walkExitLabels[NodeCloudAccount])
}

func TestBlastDepthFor(t *testing.T) {
	cases := map[string]int{
		"k8s_pod":             BlastDepthK8sWorkload, // pod → service account → role → resource
		"k8s_deployment":      BlastDepthK8sWorkload,
		"k8s_service_account": BlastDepthK8sWorkload,
		"ec2_instance":        BlastDepth,
		"lambda_function":     BlastDepth,
		"iam_role":            BlastDepth,
		"":                    BlastDepth,
	}
	for typ, want := range cases {
		assert.Equal(t, want, BlastDepthFor(typ), typ)
	}
	assert.Equal(t, 3, BlastDepthK8sWorkload)
	assert.Equal(t, 2, BlastDepth)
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
