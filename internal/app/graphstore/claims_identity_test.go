package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The counterexample behind claims_identity: a ServiceAccount in `dev` is
// annotated with a prod-admin role whose trust policy admits only `prod:admin`,
// and an internet-exposed pod runs under it. The pod really runs as the
// ServiceAccount; the hop from either of them to the role is a claim the cloud
// refuses. roleHop is the edge type correlate gave that hop.
func refusedClaimGraph(roleHop string) ([]asset.Asset, []asset.Edge) {
	const (
		pod  = "prod/pod/dev/p"
		sa   = "prod/namespace/dev/serviceaccount/x"
		role = "arn:aws:iam::111122223333:role/prod-admin"
	)
	assets := []asset.Asset{
		{ID: pod, Name: "p", Type: "k8s_pod", Provider: "kubernetes", RiskScore: 90},
		{ID: sa, Name: "x", Type: "k8s_service_account", Provider: "kubernetes"},
		{ID: role, Name: "prod-admin", Type: "iam_role", Provider: "aws"},
	}
	edges := []asset.Edge{
		{SrcID: pod, SrcType: "k8s_pod", DstID: InternetNodeID, DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}},
		{SrcID: pod, SrcType: "k8s_pod", DstID: sa, DstType: "k8s_service_account", EdgeType: "executes_as"},
		{SrcID: pod, SrcType: "k8s_pod", DstID: role, DstType: "iam_role", EdgeType: roleHop},
		{SrcID: sa, SrcType: "k8s_service_account", DstID: role, DstType: "iam_role", EdgeType: roleHop},
	}
	return assets, edges
}

// claims_identity is unsynced, so the worker never fetches it. These tests
// hand it to the worker anyway: nothing that sizes reach, risk or blast radius
// may follow it even then, while the same graph with the hop confirmed
// (executes_as) is followed by all three.
func TestRefusedIdentityClaimIsNotReach(t *testing.T) {
	const sa, role = "prod/namespace/dev/serviceaccount/x", "arn:aws:iam::111122223333:role/prod-admin"
	require.False(t, reachEdgeTypes["claims_identity"])

	_, refused := refusedClaimGraph("claims_identity")
	hops, _ := internetHops(refused)
	require.Equal(t, 1, hops[sa], "the pod does run as its ServiceAccount")
	require.NotContains(t, hops, role, "a refused annotation must not put the role on an internet path")

	_, confirmed := refusedClaimGraph("executes_as")
	hops, _ = internetHops(confirmed)
	require.Equal(t, 1, hops[role])
}

func TestRefusedIdentityClaimCarriesNoRisk(t *testing.T) {
	const pod, role = "prod/pod/dev/p", "arn:aws:iam::111122223333:role/prod-admin"
	scores := map[string]uint8{pod: 90}

	_, refused := refusedClaimGraph("claims_identity")
	require.Zero(t, computeBFSBoost(role, scores, buildAdjIndex(refused, scores)),
		"the role took risk from a pod the cloud would refuse")

	_, confirmed := refusedClaimGraph("executes_as")
	require.Greater(t, computeBFSBoost(role, scores, buildAdjIndex(confirmed, scores)), 0.0)
}

func TestRefusedIdentityClaimIsNotLoadedOrWalked(t *testing.T) {
	const pod, sa, role = "prod/pod/dev/p", "prod/namespace/dev/serviceaccount/x", "arn:aws:iam::111122223333:role/prod-admin"
	claim := asset.Edge{SrcID: pod, SrcType: "k8s_pod", DstID: role, DstType: "iam_role", EdgeType: "claims_identity"}
	require.Empty(t, relTableForEdge(claim), "a claim must not route to any graph engine rel table")
	require.Equal(t, graphschema.TierUnsynced, graphschema.TierOf("claims_identity"))

	assets, refused := refusedClaimGraph("claims_identity")
	adj := buildBlastAdjacency(assets, refused, asset.TargetGates(assets))
	for _, from := range []string{pod, sa} {
		for _, n := range adj.out[from] {
			require.NotEqual(t, role, n.id, "the blast walk reached the role from %s", from)
		}
	}

	assets, confirmed := refusedClaimGraph("executes_as")
	var reached []string
	for _, n := range buildBlastAdjacency(assets, confirmed, asset.TargetGates(assets)).out[pod] {
		reached = append(reached, n.id)
	}
	require.ElementsMatch(t, []string{sa, role}, reached)
}

// End to end through the real engine: a build that is handed the claim edges
// loads no rel for them, so Cypher finds no pod→role or ServiceAccount→role
// hop, and the role is pre-warmed as unreachable.
func TestSyncFromSources_RefusedIdentityClaimIsNotTraversable(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/prod-admin"
	rolesReached := func(roleHop string) (int, NodeSignals) {
		ctx := context.Background()
		svc, err := Open(64, 0, "")
		require.NoError(t, err)
		defer svc.Close()
		assets, edges := refusedClaimGraph(roleHop)
		require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
		res, err := svc.RunCypher(ctx, `MATCH (w:K8sWorkload)-[r]->(role:IamRole) RETURN w, r, role LIMIT 10`, 50, 50)
		require.NoError(t, err)
		v, ok := svc.nodeSignalsCache.Load(role)
		require.True(t, ok, "the role must be a loaded node either way")
		return len(res.Edges), v.(NodeSignals)
	}

	edges, signals := rolesReached("claims_identity")
	require.Zero(t, edges, "a refused claim was loaded as a traversable rel")
	require.Equal(t, ReachNone, signals.InternetHops)

	edges, signals = rolesReached("executes_as")
	require.Equal(t, 2, edges, "control: the confirmed hops from the pod and its ServiceAccount load")
	require.Equal(t, 1, signals.InternetHops)
}
