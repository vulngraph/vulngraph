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
