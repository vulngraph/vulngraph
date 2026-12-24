package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// unreadSBOMReads is runtimeReads with some repository SBOMs unread.
type unreadSBOMReads struct{ runtimeReads }

func (unreadSBOMReads) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	return asset.RepoSBOMCoverage{Read: 3, Unread: 2}, nil
}

// The finding context and must-fix decide a package's exposure on the same
// lineage rule: with the repository SBOMs unread, a distro package's exposure
// rests on its runtime lineage (its only deploy path), which here found one
// unexposed ECS service, so it is known and none, and the summary says what it
// rests on. A language package could ship through an unread repository too,
// so its exposure is unknown.
func TestPackageContext_UnreadSBOMLineageIsAGapOnlyForAPackageItCouldCarry(t *testing.T) {
	ecsRunner := asset.Edge{SrcID: "ecs-api", SrcType: "ecs_service", DstID: "img", EdgeType: "runs_image"}
	reads := unreadSBOMReads{runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}}}
	for _, tc := range []struct {
		purl      string
		wantKnown bool
	}{
		{"pkg:apk/alpine/libcrypto3@3.3.2-r0", true},
		{"pkg:golang/golang.org/x/net@0.17.0", false},
	} {
		t.Run(tc.purl, func(t *testing.T) {
			f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: tc.purl}
			blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: tc.purl, Type: "package"}}}}
			s := NewReadService(blast, nil, edgesBySource{}).WithRepositoryLineage(reads).
				WithWorkloadInventory(fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1}})
			pack, err := s.Context(t.Context(), f)
			require.NoError(t, err)
			sc := pack.SupplyChain
			require.NotNil(t, sc)
			require.Equal(t, LineageUnknown, sc.RepoRead)
			require.Equal(t, asset.DeployDeployed, sc.DeployState)
			require.Equal(t, asset.PublicAccessNone, pack.Exposure.EdgeTier)
			require.Equal(t, tc.wantKnown, pack.Exposure.EdgeKnown)
			require.Equal(t, tc.wantKnown, sc.ExposureKnown)
			if tc.wantKnown {
				require.Contains(t, sc.Summary(), "its exposure rests on the runtime lineage")
			} else {
				require.NotContains(t, sc.Summary(), "rests on the runtime lineage")
			}
		})
	}
}
