package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// clickhouseOnlyEdges are producer triples of edge types whose rels are not
// loaded, so producerEdges leaves them out, but which the ClickHouse blast
// walk still follows in their attack direction.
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
}

// blastOnlyShapes are loaded-rel shapes producerEdges has not transcribed yet
// but which decide whether a type has an exit: the Azure VM's security
// groups, and the IaC ownership the tf_ownership rule emits for any type in
// its allow-list.
var blastOnlyShapes = []producerEdge{
	{"protected_by", "azure_vm", "security_group", "collect/azure/vms.go"},
	{"defined_in", "azure_webapp", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "k8s_statefulset", "github_repo", "correlate/k8s_manifest_ownership.go"},
	{"defined_in", "s3_bucket", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "secretsmanager_secret", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "ssm_parameter", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "cloudsql_instance", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "azure_sql_server", "github_repo", "correlate/tf_ownership.go"},
	{"defined_in", "azure_sql_database", "github_repo", "correlate/tf_ownership.go"},
}

// unmodeledExits have attack exits, but none to what they front:
// graphschema declares them unwalkable with the reason.
var unmodeledExits = map[string]bool{"elastic_ip": true}

// TestBlastSinkTypesMatchProducers: every asset type the producers emit is
// walkable by the ClickHouse blast walk exactly when some edge leads an
// attacker out of it to something other than a sentinel. A type with no such
// exit must read unmeasured, never a measured zero; a type with one must not.
func TestBlastSinkTypesMatchProducers(t *testing.T) {
	exits := map[string]bool{}
	seen := map[string]bool{}
	triples := append(append(append([]producerEdge{}, producerEdges...), clickhouseOnlyEdges...), blastOnlyShapes...)
	for _, pe := range triples {
		seen[pe.srcType], seen[pe.dstType] = true, true
		dir := graphschema.AttackDirection(pe.edgeType)
		if dir == graphschema.DirNone {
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
		}
	}
}
