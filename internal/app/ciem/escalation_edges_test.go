package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestEscalationEdges(t *testing.T) {
	assets := []asset.Asset{{ID: "a", Type: "iam_role"}, {ID: "b", Type: "iam_user"}}
	paths := []PrivescResult{
		{SourcePrincipal: "a", TargetPrincipals: []string{"b", "b", "a", "elsewhere"}, Rule: PrivescRule{ID: "r1"},
			Steps: []string{"1", "2", "3", "4", "5", "6"}},
		{SourcePrincipal: "", TargetPrincipals: []string{"b"}},
		{SourcePrincipal: "unknown", TargetPrincipals: []string{"b"}},
	}
	edges, dangling := EscalationEdges(assets, paths)
	require.Equal(t, 1, dangling, "a target outside the input is counted, not written")
	require.Equal(t, []asset.Edge{{
		SrcID: "a", SrcType: "iam_role", DstID: "b", DstType: "iam_user", EdgeType: "can_escalate_to",
		Properties: map[string]string{"rule": "r1", "steps": "1 → 2 → 3 → 4 → 5"},
	}}, edges, "one edge per pair, no self-loop, steps capped at five")

	edges, dangling = EscalationEdges(assets, nil)
	require.Empty(t, edges)
	require.Zero(t, dangling)
}

// The SSM rules take their targets from the sweep's EC2 instances, so sync
// never retires their edges for a target the sweep did not resolve; every
// other rule's targets come from its grant.
func TestInstanceTargetedRule(t *testing.T) {
	require.True(t, InstanceTargetedRule("aws-privesc-19"))
	require.True(t, InstanceTargetedRule("aws-privesc-28"))
	require.False(t, InstanceTargetedRule("aws-privesc-15"))
	require.False(t, InstanceTargetedRule(""))
}
