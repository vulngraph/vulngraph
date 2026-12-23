package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Load balancers are possible-tier until a path evaluator proves them, so the
// internet-facing load balancer queries must match the edge at every tier. Gating
// them on the confirmed-only exposed flag made them permanently empty.
func TestNamedLoadBalancerQueriesCoverPossibleTier(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "lb-possible", Name: "lb-possible", Type: "load_balancer", Provider: "aws", RiskScore: 70},
		{ID: "lb-confirmed", Name: "lb-confirmed", Type: "load_balancer", Provider: "aws", RiskScore: 70},
		{ID: "lb-internal", Name: "lb-internal", Type: "load_balancer", Provider: "aws", RiskScore: 70},
		{ID: "dns-1", Name: "app.example.test", Type: "dns_record", Provider: "aws"},
	}
	possible := pathEdge("lb-possible", "load_balancer", "internet", "internet", "exposed_to_internet")
	possible.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}
	edges := []asset.Edge{
		possible,
		pathEdge("lb-confirmed", "load_balancer", "internet", "internet", "exposed_to_internet"),
		pathEdge("dns-1", "dns_record", "lb-possible", "load_balancer", "dns_points_to"),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	for _, name := range []string{"iac_orphan_lbs", "unprotected_internet_facing_lbs", "zombie_lbs", "prioritised_scan_targets", "internet_exposed_high_risk"} {
		ids := runNamedQueryIDs(t, svc, name)
		require.Contains(t, ids, "lb-possible", name)
		require.NotContains(t, ids, "lb-internal", name)
	}
	require.Contains(t, runNamedQueryIDs(t, svc, "iac_orphan_lbs"), "lb-confirmed")
}

// The attack-path and reach queries start from an internet entry at every tier.
// A possible-tier workload that runs as a role able to assume a high-risk role
// is an entry point for each of them.
func TestNamedAttackPathQueriesCoverPossibleTier(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "fn-possible", Name: "fn-possible", Type: "lambda_function", Provider: "aws", RiskScore: 80},
		{ID: "role-1", Name: "role-1", Type: "iam_role", Provider: "aws", RiskScore: 50},
		{ID: "role-2", Name: "role-2", Type: "iam_role", Provider: "aws", RiskScore: 90},
		{ID: "dns-1", Name: "app.example.test", Type: "dns_record", Provider: "aws"},
	}
	possible := pathEdge("fn-possible", "lambda_function", "internet", "internet", "exposed_to_internet")
	possible.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}
	edges := []asset.Edge{
		possible,
		pathEdge("fn-possible", "lambda_function", "role-1", "iam_role", "executes_as"),
		pathEdge("role-1", "iam_role", "role-2", "iam_role", "can_assume"),
		pathEdge("dns-1", "dns_record", "fn-possible", "lambda_function", "dns_points_to"),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	for _, name := range []string{
		"two_hop_privesc_from_internet", "ciem_full_attack_chain", "attack_path_internet_to_iam",
		"exposed_assets_with_high_risk_roles", "internet_exposed_assets",
		"dns_chain_exposure",
	} {
		require.Contains(t, runNamedQueryIDs(t, svc, name), "fn-possible", name)
	}
}

// A workload exposed at the possible tier is still an exposed workload: the
// K8s workload queries match the workload exposure edge at every tier.
func TestNamedK8sWorkloadQueriesCoverPossibleTier(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "dep-possible", Name: "dep-possible", Type: "k8s_deployment", Provider: "kubernetes", RiskScore: 80},
		{ID: "org/app", Name: "app", Type: "github_repo", Provider: "github"},
	}
	possible := pathEdge("dep-possible", "k8s_deployment", "internet", "internet", "exposed_to_internet")
	possible.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}
	edges := []asset.Edge{
		possible,
		pathEdge("org/app", "github_repo", "dep-possible", "k8s_deployment", "deploys_to"),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	for _, name := range []string{"repos_deploying_to_exposed", "supply_chain_risk", "repos_deploying_to_exposed_assets", "org_exposed_assets"} {
		params := map[string]string(nil)
		if name == "org_exposed_assets" {
			params = map[string]string{"org": "org/"}
		}
		res, err := svc.RunNamedQuery(ctx, name, params)
		require.NoError(t, err, name)
		require.Contains(t, nodeIDs(res.Nodes), "dep-possible", name)
	}
}
