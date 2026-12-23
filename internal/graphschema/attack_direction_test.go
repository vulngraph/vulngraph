package graphschema

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAttackDirectionClassifiesEveryReverseType(t *testing.T) {
	for _, e := range EdgeTypes {
		if e.Dir != DirReverse {
			require.False(t, attackForwardDespiteReverse[e.Type] || attackReverseTypes[e.Type] || attackDescriptorTypes[e.Type],
				"%s is not DirReverse in the registry; drop it from the attack direction sets", e.Type)
		} else {
			n := 0
			for _, set := range []map[string]bool{attackReverseTypes, attackForwardDespiteReverse, attackDescriptorTypes} {
				if set[e.Type] {
					n++
				}
			}
			require.Equal(t, 1, n,
				"DirReverse edge type %s must be in exactly one of attackReverseTypes / attackForwardDespiteReverse / attackDescriptorTypes", e.Type)
		}
		if attackForwardDespiteBoth[e.Type] {
			require.Equal(t, DirBoth, e.Dir, "%s is not DirBoth in the registry; drop it from attackForwardDespiteBoth", e.Type)
		}
	}
}

func TestAttackDirection(t *testing.T) {
	require.Equal(t, DirReverse, AttackDirection("sg_allows_from"))
	require.Equal(t, DirReverse, AttackDirection("exposed_to_internet"))
	require.Equal(t, DirForward, AttackDirection("accesses_secret"))
	require.Equal(t, DirBoth, AttackDirection("connected_via_sg"))
}

// The live shape: role staging-web reported blast radius 9, of which four were
// sibling roles that merely assume the same target (can_assume walked
// backwards) and the rest policy documents. An attacker holding a role moves
// to the role it can assume, never to the roles that can assume that one, and
// does not "reach" a policy document by holding the principal it is attached to.
func TestAttackDirection_IdentityCapabilityIsForwardAndPoliciesAreNotReached(t *testing.T) {
	tests := []struct {
		edgeType string
		risk     Direction
		attack   Direction
	}{
		{"can_assume", DirBoth, DirForward},
		{"can_escalate_to", DirBoth, DirForward},
		{"has_policy", DirReverse, DirNone},
		{"allows_action", DirReverse, DirNone},
	}
	for _, tc := range tests {
		t.Run(tc.edgeType, func(t *testing.T) {
			require.Equal(t, tc.risk, DirectionFor(tc.edgeType), "risk propagation is unchanged")
			require.Equal(t, tc.attack, AttackDirection(tc.edgeType))
		})
	}
}
