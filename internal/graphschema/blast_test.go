package graphschema

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The collector records an Elastic IP's attachment (its instance and
// network interface ids), so its reason names what is missing, the walk from
// the address to it, never that the attachment is not recorded.
func TestBlastUnwalkedReason_ElasticIPNamesWhatIsMissing(t *testing.T) {
	why := BlastUnwalkedReason("elastic_ip")
	assert.NotContains(t, why, "not recorded")
	assert.Contains(t, why, "its metadata records their ids")
	assert.Contains(t, why, "the walk does not follow")
}

func TestBlastUnwalkedReason(t *testing.T) {
	cases := []struct {
		assetType string
		walked    bool
	}{
		{"package", false},       // only a destination
		{"subnet", false},        // Subnet: only ever a destination
		{"cloud_account", false}, // owns is not an attack step, so nothing leaves it
		{"data_class", false},    // a sentinel destination
		{"elastic_ip", false},    // no association edge is modelled
		{"iam_policy", false},    // only a destination of has_policy/allows_action
		{"dns_zone", false},      // only a destination of member_of_zone
		{"s3_bucket", false},     // defined_in is not an attack step; only a data class is left
		{"k8s_deployment", false},
		{"container_image", false},
		{"ec2_instance", true},
		{"rds_instance", true}, // shared security groups
		{"iam_role", true},
		{"k8s_pod", true},
		{"github_repo", true},
		{"elasticache_cluster", true}, // shared security groups
		{"redshift_cluster", true},    // shared security groups
		{"iam_group", true},           // can_escalate_to
		{"cloudbuild_trigger", true},  // holds_secret
		// An unknown type loads as Asset and is walked: a producer shape not
		// declared here never turns real reach into "unmeasured".
		{"some_new_type", true},
		// Types whose onward relationships are not recorded at all: their only
		// edge is an exposure (or a DNS record naming them), so a walk could
		// only read zero.
		{"eks_cluster", false},
		{"rds_cluster", false},
		{"docdb_cluster", false},
		{"ecs_cluster", false},
		{"cloudfront_distribution", false},
		{"api_gateway", false}, // its only exit is back to the DNS record naming it
	}
	for _, c := range cases {
		t.Run(c.assetType, func(t *testing.T) {
			assert.Equal(t, c.walked, BlastUnwalkedReason(c.assetType) == "")
		})
	}
	assert.Contains(t, BlastUnwalkedReason("elastic_ip"), "Elastic IP")
	assert.Contains(t, BlastUnwalkedReason("subnet"), "none of its relationships is a step an attacker can take")
}

// Both walks follow exactly the attacker steps the engine loads: an unsynced,
// on-demand or unloaded edge type is not walked by ClickHouse either, so the
// two cannot count different reach for one seed.
func TestBlastWalked(t *testing.T) {
	cases := map[string]bool{
		"can_assume":           true,
		"executes_as":          true,
		"connected_via_sg":     true,
		"exposed_to_internet":  true,
		"in_vpc":               false, // unsynced
		"in_subnet":            false, // unsynced
		"runs_in":              false, // unsynced, though its default rel is loaded
		"member_of_zone":       false, // unsynced
		"runs_package":         false, // on demand
		"depends_on":           false, // on demand
		"peered_with":          false, // rel not loaded
		"runs_container":       false, // rel not loaded
		"has_policy":           false, // rel not loaded
		"owns":                 false, // not an attack step
		"defined_in":           false, // not an attack step
		"github_workflow_call": false, // ends at the job's own call declaration
		"holds_image":          false, // no attack direction
		"a_new_producer_edge":  true,  // unknown types fail open
	}
	for typ, want := range cases {
		assert.Equal(t, want, BlastWalked(typ), typ)
	}
}

// The root user is an iam_user, a walkable type, but nothing the graph
// records stands behind its authority: its walk is never a measurement.
func TestBlastUnwalkedSeedReason(t *testing.T) {
	cases := []struct {
		assetType, id string
		walked        bool
	}{
		{"iam_user", "arn:aws:iam::123456789012:root", false},
		{"iam_user", "arn:aws-us-gov:iam::123456789012:root", false},
		{"iam_user", "arn:aws:iam::123456789012:user/root", true},
		{"iam_user", "arn:aws:iam::123456789012:user/alice", true},
		{"iam_role", "arn:aws:iam::123456789012:role/root", true},
		{"iam_user", "root", true},
		{"iam_user", "arn:aws:iam:::root", true},
		{"iam_user", "arn:aws:sts::123456789012:root", true},
		{"cloud_account", "123456789012", false},
		{"package", "pkg:pypi/setuptools@1.0", false},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			assert.Equal(t, c.walked, BlastUnwalkedSeedReason(c.assetType, c.id) == "")
		})
	}
	assert.Contains(t, AccountRootReason("arn:aws:iam::123456789012:root"), "every permission")
	assert.Contains(t, BlastUnwalkedReason("cloud_account"), "every resource in it")
}

func TestOwnsAndDefinedInAreNotAttackEdges(t *testing.T) {
	assert.Equal(t, DirNone, AttackDirection("owns"))
	assert.Equal(t, DirNone, AttackDirection("defined_in"))
	assert.Equal(t, DirNone, AttackDirection("github_workflow_call"), "a call declaration is not reached by holding the workflow")
	assert.Equal(t, DirForward, DirectionFor("github_workflow_call"), "its risk still propagates in the BFS")
	assert.False(t, exitLabels[NodeCloudAccount])
}

// An AWS role or user is walked, but only its secret and assume edges are
// modelled: what it reaches is a floor. A type the walk models in full, or one
// it cannot walk at all (a sink), is no lower bound.
func TestBlastLowerBoundReason(t *testing.T) {
	for _, typ := range []string{"iam_role", "iam_user", "iam_group"} {
		assert.NotEmpty(t, BlastLowerBoundReason(typ), typ)
		assert.Empty(t, BlastUnwalkedReason(typ), "%s is walked, so its radius is a lower bound, not unmeasured", typ)
	}
	for _, typ := range []string{"ec2_instance", "k8s_pod", "azure_managed_identity", "s3_bucket", ""} {
		assert.Empty(t, BlastLowerBoundReason(typ), typ)
	}
}

func TestBlastDepthFor(t *testing.T) {
	cases := map[string]int{
		"k8s_pod":             BlastDepthK8sWorkload, // pod → service account → role → resource
		"k8s_deployment":      BlastDepthK8sWorkload,
		"k8s_service_account": BlastDepth, // service account → role → resource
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

func TestIsSentinelNode(t *testing.T) {
	for _, id := range []string{InternetNodeID, SecretWildcardNodeID, DataClassIDPrefix + "pii"} {
		assert.True(t, IsSentinelNode(id, ""), id)
	}
	assert.True(t, IsSentinelNode("anything", "internet"), "a sentinel type is a sentinel whatever its id")
	assert.False(t, IsSentinelNode("i-1", "ec2_instance"))
	assert.False(t, IsSentinelNode("internet_gateway", ""), "an id that only starts with internet is a resource")
}

// A stored floor at the walk's budget was cut by it; any other is an AWS
// identity's unmodelled grants.
func TestBlastLowerBoundNoteFor(t *testing.T) {
	assert.Equal(t, BlastBudgetNote, BlastLowerBoundNoteFor(BlastNodeBudget))
	assert.Equal(t, BlastLowerBoundNote, BlastLowerBoundNoteFor(BlastNodeBudget-1))
	assert.Equal(t, BlastLowerBoundNote, BlastLowerBoundNoteFor(0))
}

// A floor names what made it one, both when both did.
func TestBlastFloorReason(t *testing.T) {
	assert.Equal(t, "", BlastFloorReason(false, ""))
	assert.Equal(t, BlastLowerBoundNote, BlastFloorReason(false, BlastLowerBoundNote))
	assert.Equal(t, BlastBudgetNote, BlastFloorReason(true, ""))
	assert.Equal(t, BlastBudgetNote+"; "+BlastIdentityAlsoNote, BlastFloorReason(true, BlastLowerBoundNote))
	// A reason other than the identity gap is named as it is, never called
	// the identity's data-plane grants.
	assert.Equal(t, BlastBudgetNote+"; "+BlastUnconfirmedNote, BlastFloorReason(true, BlastUnconfirmedNote))
	assert.Equal(t, BlastBudgetNote+"; "+BlastIdentityAlsoNote+"; "+BlastUnconfirmedNote,
		BlastFloorReason(true, BlastLowerBoundJoin(BlastLowerBoundNote, BlastUnconfirmedNote)))
}

// Every distinct reason is named once, in order.
func TestBlastLowerBoundJoin(t *testing.T) {
	assert.Equal(t, "", BlastLowerBoundJoin())
	assert.Equal(t, "", BlastLowerBoundJoin("", ""))
	assert.Equal(t, BlastLowerBoundNote, BlastLowerBoundJoin("", BlastLowerBoundNote, BlastLowerBoundNote))
	both := BlastLowerBoundJoin(BlastLowerBoundNote, BlastUnconfirmedNote)
	assert.Equal(t, BlastLowerBoundNote+"; "+BlastUnconfirmedNote, both)
	assert.Equal(t, both, BlastLowerBoundJoin(both, BlastUnconfirmedNote), "a joined reason is not repeated")
}

// A GitHub workflow is a floor by its runners: a job on a self-hosted runner,
// or runners not read, is one; GitHub-hosted runners only are not. A type the
// metadata says nothing about keeps its type's answer.
func TestBlastLowerBoundReasonOf(t *testing.T) {
	assert.Equal(t, BlastWorkflowRunnerNote, BlastLowerBoundReasonOf("github_workflow", map[string]string{WorkflowSelfHostedJobsKey: `["build"]`}))
	assert.Equal(t, BlastWorkflowRunnerNote, BlastLowerBoundReasonOf("github_workflow", nil), "not read is unknown, a floor")
	assert.Empty(t, BlastLowerBoundReasonOf("github_workflow", map[string]string{WorkflowSelfHostedJobsKey: "[]"}))
	assert.Empty(t, BlastLowerBoundReason("github_workflow"), "the type alone decides nothing")
	assert.Equal(t, BlastLowerBoundNote, BlastLowerBoundReasonOf("iam_role", nil))
	assert.Empty(t, BlastLowerBoundReasonOf("ec2_instance", nil))
	assert.Contains(t, BlastLowerBoundMetadataKeys(), WorkflowSelfHostedJobsKey)
}

// Every type a structural walk is a floor from is a blast sink, so the floor
// gives the sink's own reason.
func TestBlastUnrecordedReachAreSinks(t *testing.T) {
	for typ := range blastUnrecordedReach {
		assert.NotEmpty(t, blastSinkTypes[typ], typ)
	}
}

// A structural walk is a floor only from a sink whose reach exceeds its
// recorded edges: a bucket, a secret, an image, a controller, an account
// root. A VPC, a DNS zone or a policy has every structural edge recorded.
func TestBlastSinkReason(t *testing.T) {
	for _, typ := range []string{"s3_bucket", "exposed_secret", "secretsmanager_secret", "container_image", "k8s_deployment"} {
		assert.Equal(t, blastSinkTypes[typ], BlastSinkReason(typ, "x"), typ)
	}
	for _, typ := range []string{"vpc", "dns_zone", "iam_policy", "package", "elastic_ip", "k8s_role", "ec2_instance"} {
		assert.Empty(t, BlastSinkReason(typ, "x"), typ)
	}
	assert.Equal(t, RootUserReachReason, BlastSinkReason("iam_user", "arn:aws:iam::111111111111:root"))
}

func TestDataStoresHaveUnrecordedReach(t *testing.T) {
	for _, typ := range []string{"dynamodb_table", "efs_file_system", "azure_blob_container", "firestore_collection"} {
		t.Run(typ, func(t *testing.T) {
			why := BlastUnwalkedReason(typ)
			assert.Contains(t, why, "contents unlock")
			assert.Equal(t, why, BlastSinkReason(typ, "example"))
		})
	}
	assert.Empty(t, BlastUnwalkedReason("elasticache_cluster"))
	assert.Empty(t, BlastSinkReason("elasticache_cluster", "example"))
}
