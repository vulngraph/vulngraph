package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// A ServiceAccount in `dev` annotated with a prod-admin role whose trust policy
// admits only `prod:admin` holds a claim the cloud refuses (claims_identity).
// No blast radius may reach the role through it, from the ServiceAccount or
// from the pod that runs under it: not the attacker walk (enrichment, the
// responder, MCP, the ClickHouse fallback for the graph engine walk), and not the
// structural walks behind the asset page's "Reaches N assets".
func TestBlastRadius_DoesNotFollowARefusedIdentityClaim(t *testing.T) {
	repo := newFakeRepo()
	for _, id := range []string{"pod", "sa", "prod-admin", "everything", "trusted-pod", "trusted-sa"} {
		repo.addAsset(id)
	}
	repo.link("pod", "sa", "executes_as")
	repo.link("pod", "prod-admin", "claims_identity")
	repo.link("sa", "prod-admin", "claims_identity")
	repo.link("prod-admin", "everything", "can_assume")
	repo.link("trusted-pod", "trusted-sa", "executes_as")
	repo.link("trusted-sa", "prod-admin", "executes_as")
	svc := NewService(repo)

	br, err := svc.BlastRadius(context.Background(), "pod", 4)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"pod", "sa"}, assetIDs(br))
	for _, e := range br.Edges {
		require.NotEqual(t, "claims_identity", e.EdgeType)
	}

	// The role is not reached backwards along the claim either.
	fromRole, err := svc.BlastRadius(context.Background(), "prod-admin", 4)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"prod-admin", "everything"}, assetIDs(fromRole))

	for _, dir := range []Direction{DirOut, DirBoth} {
		structural, err := svc.BlastRadiusDir(context.Background(), "pod", 4, dir)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"pod", "sa"}, assetIDs(structural), "direction %s", dir)
	}
	whoReaches, err := svc.BlastRadiusDir(context.Background(), "prod-admin", 4, DirIn)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"prod-admin", "trusted-sa", "trusted-pod"}, assetIDs(whoReaches))

	// Control: the same shape backed by the trust policy reaches the role.
	trusted, err := svc.BlastRadius(context.Background(), "trusted-pod", 4)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"trusted-pod", "trusted-sa", "prod-admin", "everything"}, assetIDs(trusted))
}

// The ClickHouse attack walk filters by type in SQL: the claim must be in the
// outgoing exclusion list and absent from the incoming inclusion list, or the
// query fetches it and the count depends on the Go-side filter alone.
func TestAttackDirectionTypes_ExcludeARefusedIdentityClaim(t *testing.T) {
	require.Contains(t, attackOutgoingExcluded, "claims_identity")
	require.NotContains(t, attackIncomingIncluded, "claims_identity")
	require.NotContains(t, attackOutgoingExcluded, "executes_as")
}
