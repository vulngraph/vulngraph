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

// "Instances a security group opens to 0.0.0.0/0" returns only instances whose
// exposure the rule traced to a world-open SG rule, not every exposed asset
// that happens to sit in a security group.
func TestQuickStart_SGOpenToWorldChecksTheRule(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	exposed := func(id, via string) asset.Edge {
		e := pathEdge(id, "ec2_instance", "internet", "internet", "exposed_to_internet")
		e.Properties["via"] = via
		return e
	}
	assets := []asset.Asset{
		{ID: "i-open", Name: "open", Type: "ec2_instance", Provider: "aws", PublicIP: "203.0.113.10"},
		{ID: "i-unread", Name: "unread", Type: "ec2_instance", Provider: "aws", PublicIP: "203.0.113.11"},
		{ID: "sg-open", Name: "open", Type: "security_group", Provider: "aws"},
		{ID: "sg-unread", Name: "unread", Type: "security_group", Provider: "aws"},
	}
	edges := []asset.Edge{
		exposed("i-open", "aws_sg_world_open"),
		exposed("i-unread", "aws_sg_unknown"),
		pathEdge("i-open", "ec2_instance", "sg-open", "security_group", "connected_via_sg"),
		pathEdge("i-unread", "ec2_instance", "sg-unread", "security_group", "connected_via_sg"),
	}
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, nil))

	require.ElementsMatch(t, []string{"i-open", "sg-open", "internet"}, quickStartIDs(t, svc, "sg-open-to-internet"))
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
