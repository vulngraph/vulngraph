package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

func quickStartIDs(t *testing.T, svc *Service, id string) []string {
	t.Helper()
	res, err := svc.RunCypherBudget(context.Background(), uiCypherExample(t, id), DefaultBudget)
	require.NoError(t, err, id)
	ids := make([]string, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

// "Security groups open to 0.0.0.0/0" lists the groups whose ingress fails a
// world-open posture check, at every tier and whether or not anything is
// attached: the same set as those posture findings. It used to start from
// confirmed-exposed instances and missed groups on possible-tier load
// balancers and unattached groups.
func TestQuickStart_SGOpenToWorldListsTheGroups(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	sg := func(id, ingress string) asset.Asset {
		return asset.Asset{ID: id, Name: id, Type: "security_group", Provider: "aws", Metadata: map[string]string{"ingress": ingress}}
	}
	assets := []asset.Asset{
		sg("sg-ssh", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`),
		sg("sg-unattached", `[{"protocol":"-1","from_port":0,"to_port":0,"cidrs":["::/0"]}]`),
		sg("sg-https", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		sg("sg-office", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["198.51.100.0/24"]}]`),
		{ID: "nlb-1", Name: "nlb", Type: "load_balancer", Provider: "aws"},
	}
	edges := []asset.Edge{
		pathEdge("nlb-1", "load_balancer", "sg-ssh", "security_group", "connected_via_sg"),
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))

	require.ElementsMatch(t, []string{"sg-ssh", "nlb-1", "sg-unattached"}, quickStartIDs(t, svc, "sg-open-to-internet"))
}

// The exposure a public Service creates lands on the workloads it selects; a
// quick start that looked for exposed k8s_service assets returned nothing by
// construction.
func TestQuickStart_ExposedK8sFindsTheWorkloads(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "pod-web", Name: "web", Type: "k8s_pod", Provider: "k8s"},
		{ID: "pod-internal", Name: "internal", Type: "k8s_pod", Provider: "k8s"},
		{ID: "ing-public", Name: "public", Type: "k8s_ingress", Provider: "k8s"},
		{ID: "svc-lb", Name: "lb", Type: "k8s_service", Provider: "k8s"},
	}
	edges := []asset.Edge{
		pathEdge("pod-web", "k8s_pod", "internet", "internet", "exposed_to_internet"),
		pathEdge("ing-public", "k8s_ingress", "internet", "internet", "exposed_to_internet"),
		pathEdge("svc-lb", "k8s_service", "pod-web", "k8s_pod", "targets"),
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))

	require.ElementsMatch(t, []string{"pod-web", "ing-public", "internet"}, quickStartIDs(t, svc, "k8s-internet-exposed-services"))
}

// A score quick start filters and orders on n.score, the propagated graph risk
// the console's Graph risk column shows, and the engine applies both.
func TestQuickStart_HighRiskRolesFilterAndOrderOnScore(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "role-90", Name: "a", Type: "iam_role", Provider: "aws", RiskScore: 90},
		{ID: "role-95", Name: "b", Type: "iam_role", Provider: "aws", RiskScore: 95},
		{ID: "role-40", Name: "c", Type: "iam_role", Provider: "aws", RiskScore: 40},
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{}, nil))

	res, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, "high-risk-roles"), DefaultBudget)
	require.NoError(t, err)
	got := make([]explore.Node, 0, len(res.Nodes))
	got = append(got, res.Nodes...)
	require.Len(t, got, 2)
	require.Equal(t, "role-95", got[0].ID)
	require.Equal(t, 95, got[0].Score)
	require.Equal(t, "role-90", got[1].ID)
}
