package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// The live shape behind "blast radius 9" on role staging-web: it can assume one
// gateway role, four sibling roles can assume the same gateway, and policy
// documents hang off both roles. The attacker walk (the ClickHouse fallback the
// enrich blast count confirms against) reaches the gateway and nothing else:
// can_assume is followed from the assuming role only, and a policy document is
// a description of a grant, not an asset reached.
func TestBlastRadius_AttackerWalkFollowsCanAssumeForwardAndSkipsPolicies(t *testing.T) {
	repo := newFakeRepo()
	for _, id := range []string{"staging-web", "gateway", "sib-1", "sib-2", "sib-3", "sib-4", "pol-1", "pol-2", "pol-3"} {
		repo.addAsset(id)
	}
	repo.link("staging-web", "gateway", "can_assume")
	for _, sib := range []string{"sib-1", "sib-2", "sib-3", "sib-4"} {
		repo.link(sib, "gateway", "can_assume")
	}
	repo.link("staging-web", "pol-1", "has_policy")
	repo.link("staging-web", "pol-2", "allows_action")
	repo.link("gateway", "pol-3", "has_policy")
	svc := NewService(repo)

	br, err := svc.BlastRadius(context.Background(), "staging-web", 3)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"staging-web", "gateway"}, assetIDs(br))

	fromGateway, err := svc.BlastRadius(context.Background(), "gateway", 3)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"gateway"}, assetIDs(fromGateway), "a role does not reach the roles that can assume it")
}
