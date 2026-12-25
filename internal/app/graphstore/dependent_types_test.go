package graphstore

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// dependentOnlyShapes are dependent-edge producers the triple lists above
// have not transcribed. They bear only on which types a dependent edge lands
// on, so they are kept out of the blast-sink pin.
var dependentOnlyShapes = []producerEdge{
	{"dns_points_to", "dns_record", "azure_public_ip", "correlate/rules.go"},
	{"dns_points_to", "dns_record", "cloudflare_tunnel", "collect/cloudflare/tunnels.go"},
	{"dns_points_to", "dns_record", "azure_vm", "correlate/rules.go"},
}

// TestDependentTypesMatchProducers pins graphschema's dependents declaration to
// what the producers emit, as TestBlastSinkTypesMatchProducers does for the
// sinks. Every type a dependent edge lands on is declared measured
// (DependentTargetTypes) or a floor (DependentFloorTypes); every declared type
// has a producer, or the declaration claims a measurement nothing makes; and
// a security group, whose members only some types report, is a floor: a 0
// read for it once said "tightening it breaks nothing" beside a running
// instance.
func TestDependentTypesMatchProducers(t *testing.T) {
	dependent := map[string]bool{}
	for _, et := range graphschema.DependentEdgeTypes {
		dependent[et] = true
	}
	landed := map[string]bool{}
	sgMembers := map[string]bool{}
	triples := append(append(append(append([]producerEdge{}, producerEdges...), clickhouseOnlyEdges...), blastOnlyShapes...), dependentOnlyShapes...)
	for _, pe := range triples {
		if !dependent[pe.edgeType] || graphschema.IsSentinelNodeType(pe.dstType) {
			continue
		}
		landed[pe.dstType] = true
		if pe.dstType == "security_group" {
			sgMembers[pe.srcType] = true
		}
	}
	for typ := range landed {
		declared := graphschema.DependentsModelled(typ) || graphschema.DependentsFloor(typ)
		assert.True(t, declared, "a dependent edge lands on %s: declare it in graphschema.DependentTargetTypes or DependentFloorTypes", typ)
	}
	for _, typ := range append(append([]string{}, graphschema.DependentTargetTypes...), graphschema.DependentFloorTypes...) {
		assert.True(t, landed[typ], "%s is declared, but no transcribed producer lands a dependent edge on it", typ)
		assert.False(t, graphschema.DependentsModelled(typ) && graphschema.DependentsFloor(typ), "%s is declared both measured and a floor", typ)
	}

	// Every SG member a producer reports is one SharedSecurityGroup reads,
	// and that set is not every type a group can front: it stays a floor.
	read := correlate.SharedSecurityGroup{}.InterestedIn()
	for typ := range sgMembers {
		assert.True(t, slices.Contains(read, typ), "%s is a security group member SharedSecurityGroup does not read", typ)
	}
	assert.True(t, graphschema.DependentsFloor("security_group"))
	assert.False(t, graphschema.DependentsModelled("security_group"))
	// An image-packaged Lambda function, or an EKS cluster with no workload
	// inventory, runs an image with no runs_image edge.
	for _, typ := range []string{"container_image", "container"} {
		assert.True(t, graphschema.DependentsFloor(typ), typ)
		assert.False(t, graphschema.DependentsModelled(typ), typ)
	}
}
