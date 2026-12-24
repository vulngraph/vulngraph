package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// One answer per response: a package whose must-fix verdict rests on a modeled
// internet path to a workload running it (enrich read the workload's graph
// hops) must not be shown with its workloads' exposure unknown just because
// the lineage read sees only direct exposure edges and no SBOM was read.
func TestSupplyChainExposureCarriesTheVerdictsModeledReach(t *testing.T) {
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: "pkg:a", Type: "package"}}}}
	build := func(f finding.Finding, exposure fakeLineage) ContextPack {
		reader := &repositoryReads{
			repos:    []asset.Edge{{SrcID: "org/a", SrcType: "github_repo"}, {SrcID: "org/b", SrcType: "github_repo"}},
			targets:  []asset.Edge{{DstID: "prod/api", DstType: "k8s_deployment"}},
			coverage: &asset.RepoSBOMCoverage{Unread: 959}, require: require.New(t),
		}
		pack, err := NewReadService(blast, nil, exposure).WithRepositoryLineage(reader).Context(t.Context(), f)
		require.NoError(t, err)
		return pack
	}
	pkg := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:a"}
	modeled := pkg
	modeled.MustFixClass = "elevated"
	modeled.MustFixReason = "vulnerable package deployed to a workload with a modeled internet path (supply-chain lineage)"

	unknown := build(pkg, fakeLineage{})
	require.False(t, unknown.SupplyChain.ExposureKnown, "without the verdict an unread SBOM leaves exposure unknown")

	got := build(modeled, fakeLineage{})
	require.True(t, got.SupplyChain.ExposureKnown)
	require.Equal(t, ExposureModeledPath, got.SupplyChain.ExposureTier)
	require.True(t, got.Exposure.ModeledReach())
	require.False(t, got.Exposure.InternetFacing, "a modeled path is not an observed exposure")
	facing, _ := got.Exposure.Observations()
	require.Contains(t, facing, "reachable")
	require.Contains(t, got.fingerprintExtra(), "exp:edge:reachable")
	require.NotContains(t, got.fingerprintExtra(), "exp:edge:unknown")

	// A direct exposure edge the read did find is stronger evidence and stands.
	direct := build(modeled, fakeLineage{out: exposureOf(asset.PublicAccessConfirmed)})
	require.Equal(t, asset.PublicAccessConfirmed, direct.SupplyChain.ExposureTier)
	require.True(t, direct.Exposure.InternetFacing)
}
