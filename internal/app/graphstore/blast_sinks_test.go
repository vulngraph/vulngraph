package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// clickhouseOnlyEdges are producer triples of edge types the engine does not
// load, so producerEdges leaves them out. They are in graph_edges, and no
// blast walk follows them (graphschema.BlastWalked), so the types they touch
// are judged on their other edges.
var clickhouseOnlyEdges = []producerEdge{
	{"owns", "cloud_account", "ec2_instance", "collect/aws/aws.go"},
	{"has_policy", "iam_role", "iam_policy", "collect/aws/iam_principals.go"},
	{"has_policy", "iam_user", "iam_policy", "collect/aws/iam_principals.go"},
	{"allows_action", "iam_role", "iam_policy", "correlate/iam_permissions.go"},
	{"runs_container", "ecs_service", "container", "collect/aws/ecs.go"},
	{"runs_container", "k8s_pod", "container", "collect/kubernetes/pods.go"},
	{"peered_with", "vpc", "vpc", "collect/aws/peering.go"},
	{"in_vpc", "ec2_instance", "vpc", "collect/aws/instances.go"},
	{"in_subnet", "ec2_instance", "subnet", "collect/aws/instances.go"},
	{"member_of_zone", "dns_record", "dns_zone", "collect/aws/route53.go"},
	{"runs_in", "azure_sql_database", "azure_sql_server", "collect/azure/sql.go"},
	{"mentioned_in", "iam_role", "github_repo", "app/correlate/declared_identity.go"},
	{"mentioned_in", "iam_user", "github_repo", "app/correlate/declared_identity.go"},
	{"mentioned_in", "gcp_service_account", "github_repo", "app/correlate/declared_identity.go"},
}

// blastOnlyShapes are loaded-rel shapes producerEdges has not transcribed yet
// but which bear on whether a type has an exit: the Azure VM's security
// groups, and the IaC ownership (defined_in) the tf_ownership and manifest
// rules emit, which is not an attacker step and so leaves these types sinks.
var blastOnlyShapes = []producerEdge{
	{"protected_by", "azure_vm", "security_group", "collect/azure/vms.go"},
	{"executes_as", "azure_webapp", "azure_managed_identity", "correlate/executes_as.go"},
	{"executes_as", "azure_function", "azure_service_principal", "correlate/executes_as.go"},
	{"defined_in", "k8s_statefulset", "github_repo", "correlate/k8s_manifest_ownership.go"},
	{"defined_in", "s3_bucket", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "secretsmanager_secret", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "ssm_parameter", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "cloudsql_instance", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "azure_sql_server", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "azure_sql_database", "github_repo", "correlate/tf_ownership.go"},
}

// TestBlastSeedTypeLabelsWithoutATypeColumnHoldOneType pins blastSeedType's
// assumption: a label it cannot read a type column from holds a single asset
// type, so naming the label names the seed's walkability and depth.
func TestBlastSeedTypeLabelsWithoutATypeColumnHoldOneType(t *testing.T) {
	for _, n := range graphschema.NodeLabels {
		if labelHasTypeColumn(n) {
			continue
		}
		assert.LessOrEqual(t, len(n.AssetTypes), 1, "%s holds several types but has no type column", n.Name)
	}
	k8s, _ := graphschema.NodeLabelByName(graphschema.NodeK8sWorkload)
	assert.True(t, labelHasTypeColumn(k8s), "a pod and a service account differ in depth, so the type is read")
}

// unmodeledExits have attack exits, but none to what they front:
// graphschema declares them unwalkable with the reason.
var unmodeledExits = map[string]bool{"elastic_ip": true, "api_gateway": true}

// TestBlastSinkTypesMatchProducers: every asset type the producers emit is
// walkable exactly when some walked edge leads an attacker out of it to
// something other than a sentinel. A type with no such
// exit must read unmeasured, never a measured zero; a type with one must not.
func TestBlastSinkTypesMatchProducers(t *testing.T) {
	exits := map[string]bool{}
	seen := map[string]bool{}
	triples := append(append(append([]producerEdge{}, producerEdges...), clickhouseOnlyEdges...), blastOnlyShapes...)
	for _, pe := range triples {
		seen[pe.srcType], seen[pe.dstType] = true, true
		dir := graphschema.AttackDirection(pe.edgeType)
		if !graphschema.BlastWalked(pe.edgeType) {
			continue
		}
		if dir != graphschema.DirReverse && !graphschema.IsSentinelNodeType(pe.dstType) {
			exits[pe.srcType] = true
		}
		if dir != graphschema.DirForward && !graphschema.IsSentinelNodeType(pe.srcType) {
			exits[pe.dstType] = true
		}
	}
	for typ := range seen {
		if graphschema.IsSentinelNodeType(typ) {
			continue
		}
		why := graphschema.BlastUnwalkedReason(typ)
		if unmodeledExits[typ] {
			assert.True(t, exits[typ], "%s is declared unmodelled but has no exit at all: make it a sink", typ)
			assert.NotEmpty(t, why, typ)
			continue
		}
		if exits[typ] {
			assert.Empty(t, why, "%s has an attack exit but reads unwalkable", typ)
		} else {
			assert.NotEmpty(t, why, "%s has no attack exit but reads walkable: declare it in graphschema.blastSinkTypes", typ)
			// The fallback is for types no producer connects at all; a type a
			// producer emits says why it has no reach of its own.
			assert.NotEqual(t, graphschema.BlastNotModelledReason, why, "%s: declare why in graphschema.blastSinkTypes", typ)
		}
	}
}
