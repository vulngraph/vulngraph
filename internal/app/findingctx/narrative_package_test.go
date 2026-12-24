package findingctx

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// A package purl has no exposed_to_internet edge, so its exposure is its running
// workloads': the narrative must say what they have, and unknown when unread.
func TestBuildNarrative_PackageExposureComesFromRunningWorkloads(t *testing.T) {
	pkg := finding.Finding{Title: "CVE in curl", ResourceID: "pkg:deb/debian/curl@7.88.1", ResourceType: "package", Source: "supply_chain"}
	tests := []struct {
		name     string
		exposure respond.ExposureFlags
		path     respond.SupplyChainPath
		want     string
		not      string
	}{
		{"confirmed workload", respond.ExposureFlags{InternetFacing: true, EdgeKnown: true, EdgeTier: asset.PublicAccessConfirmed, PeersKnown: true},
			respond.SupplyChainPath{DeployState: asset.DeployDeployed, Running: 1}, "has confirmed internet exposure", "no confirmation"},
		{"possible workload", respond.ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessPossible, PeersKnown: true},
			respond.SupplyChainPath{DeployState: asset.DeployDeployed, Running: 1}, "possible-tier exposure", "no confirmation"},
		{"deployed, none exposed", respond.ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessNone, PeersKnown: true},
			respond.SupplyChainPath{DeployState: asset.DeployDeployed, Running: 1}, "has an observed internet exposure", "is internet-exposed is unknown"},
		{"unknown deploy state", respond.ExposureFlags{PeersKnown: true},
			respond.SupplyChainPath{DeployState: asset.DeployUnknown, InventoryGap: "1 container runtime has no workload inventory (1 EKS cluster)"},
			"is internet-exposed is unknown", "no confirmation"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.path.RepoRead, tc.path.WorkloadRead = respond.LineageComplete, respond.LineageComplete
			n := buildNarrative(respond.ContextPack{Finding: pkg, Exposure: tc.exposure, SupplyChain: &tc.path})
			require.Contains(t, n, tc.want)
			require.NotContains(t, n, tc.not)
		})
	}
}

func TestRepositoryLineageResponse_CarriesDeployState(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{Source: "supply_chain"},
		SupplyChain: &respond.SupplyChainPath{
			RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete,
			DeployState: asset.DeployUnknown, InventoryGap: "1 container runtime has no workload inventory (1 EKS cluster)",
		},
	}
	out := ToResponse(FindingContext{ContextPack: pack}).RepositoryLineage
	require.Equal(t, "unknown", out.DeployState)
	require.Contains(t, out.InventoryGap, "no workload inventory")
}
