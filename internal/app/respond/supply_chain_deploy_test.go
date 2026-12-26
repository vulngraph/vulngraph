package respond

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const scPkg = "pkg:deb/debian/curl@7.88.1"

// runtimeReads scripts the lineage reads of a package that sits in one image.
type runtimeReads struct {
	image      string
	runners    []asset.Edge // runs_image sources of the image
	runtimeErr error        // runs_package read
	runnersErr error        // runs_image read
}

func (r runtimeReads) LineageSources(_ context.Context, ids []string, relation string, _ int) ([]asset.Edge, bool, error) {
	switch relation {
	case "depends_on":
		return nil, false, nil
	case "runs_package":
		if r.runtimeErr != nil {
			return nil, false, r.runtimeErr
		}
		return []asset.Edge{{SrcID: r.image, SrcType: "container_image", DstID: scPkg}}, false, nil
	case "runs_image":
		return r.runners, false, r.runnersErr
	}
	return nil, false, errors.New("unexpected relation " + relation)
}

func (runtimeReads) LineageTargets(context.Context, []string, string, int) ([]asset.Edge, bool, error) {
	return nil, false, nil
}

// RepoSBOMCoverage reports every repository SBOM read, so the repository half
// is complete and these cases isolate the runtime lineage.
func (runtimeReads) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	return asset.RepoSBOMCoverage{Read: 1}, nil
}

// edgesBySource answers exposed_to_internet reads per workload.
type edgesBySource map[string][]asset.Edge

// ExposureAssessByID assesses a workload's exposure over its edges, behind a
// fresh sweep.
func (e edgesBySource) ExposureAssessByID(_ context.Context, id string) (string, asset.ExposureUnknown, error) {
	return fakeAssess(e[id], "")
}

func (e edgesBySource) EdgesOut(_ context.Context, src, _ string) ([]asset.Edge, error) {
	return e[src], nil
}
func (edgesBySource) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	return nil, nil
}
func (edgesBySource) EdgesIntoTypes(context.Context, string, []string) ([]asset.Edge, error) {
	return nil, nil
}

type fakeInventoryReader struct {
	inv asset.WorkloadInventory
	err error
}

func (f fakeInventoryReader) WorkloadInventory(context.Context) (asset.WorkloadInventory, error) {
	return f.inv, f.err
}

func exposureOf(tier string) []asset.Edge {
	return []asset.Edge{{EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: tier}}}
}

func TestPackageContext_DeployStateAndExposureFromImageLineage(t *testing.T) {
	ecsRunner := asset.Edge{SrcID: "ecs-api", SrcType: "ecs_service", DstID: "img", EdgeType: "runs_image"}
	ecsOnly := fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1}}
	unreadEKS := fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1, Unread: []asset.UnreadRuntime{{ID: "arn:aws:eks:eu-west-1:111111111111:cluster/prod"}}}}

	tests := []struct {
		name         string
		reads        runtimeReads
		exposure     edgesBySource
		inventory    InventoryReader
		wantState    asset.DeployState
		wantWorkload []string
		wantTier     string
		wantKnown    bool
		wantFacing   bool
		wantSummary  []string
	}{
		{
			name: "ECS service runs the image and is exposed", reads: runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}},
			exposure: edgesBySource{"ecs-api": exposureOf(asset.PublicAccessConfirmed)}, inventory: unreadEKS,
			wantState: asset.DeployDeployed, wantWorkload: []string{"ecs-api"}, wantTier: asset.PublicAccessConfirmed, wantKnown: true, wantFacing: true,
			wantSummary: []string{"Deploy state: deployed", "1 distinct workload"},
		},
		{
			name: "possible-tier workload rolls up as possible", reads: runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}},
			exposure: edgesBySource{"ecs-api": exposureOf(asset.PublicAccessPossible)}, inventory: ecsOnly,
			wantState: asset.DeployDeployed, wantWorkload: []string{"ecs-api"}, wantTier: asset.PublicAccessPossible, wantKnown: true,
		},
		{
			name:      "strongest tier among workloads wins",
			reads:     runtimeReads{image: "img", runners: []asset.Edge{ecsRunner, {SrcID: "pod-1", SrcType: "k8s_pod"}}},
			exposure:  edgesBySource{"ecs-api": exposureOf(asset.PublicAccessPossible), "pod-1": exposureOf(asset.PublicAccessConfirmed)},
			inventory: ecsOnly, wantState: asset.DeployDeployed, wantWorkload: []string{"ecs-api", "pod-1"}, wantTier: asset.PublicAccessConfirmed, wantKnown: true, wantFacing: true,
		},
		{
			name: "deployed, no workload exposed", reads: runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}},
			exposure: edgesBySource{}, inventory: ecsOnly,
			wantState: asset.DeployDeployed, wantWorkload: []string{"ecs-api"}, wantTier: asset.PublicAccessNone, wantKnown: true,
		},
		{
			name: "no workload, an EKS cluster has no inventory: unknown, exposure unmeasured", reads: runtimeReads{image: "img"},
			exposure: edgesBySource{}, inventory: unreadEKS,
			wantState: asset.DeployUnknown, wantTier: asset.PublicAccessNone, wantKnown: false,
			wantSummary: []string{"Deploy state: unknown", "no workload inventory", "not evidence that none exists"},
		},
		{
			name: "no workload, every runtime inventoried: absent, exposure measured as none", reads: runtimeReads{image: "img"},
			exposure: edgesBySource{}, inventory: ecsOnly,
			wantState: asset.DeployAbsent, wantTier: asset.PublicAccessNone, wantKnown: true,
			wantSummary: []string{"Deploy state: absent"},
		},
		{
			name: "no inventory wired never proves absence", reads: runtimeReads{image: "img"},
			exposure: edgesBySource{}, inventory: nil,
			wantState: asset.DeployUnknown, wantTier: asset.PublicAccessNone, wantKnown: false,
		},
		{
			name: "inventory unreadable is unknown", reads: runtimeReads{image: "img"},
			exposure: edgesBySource{}, inventory: fakeInventoryReader{err: errors.New("ch down")},
			wantState: asset.DeployUnknown, wantTier: asset.PublicAccessNone, wantKnown: false,
		},
		{
			name: "runs_package read failed: lineage not read, never absent", reads: runtimeReads{runtimeErr: errors.New("timeout")},
			exposure: edgesBySource{}, inventory: ecsOnly,
			wantState: asset.DeployUnknown, wantTier: asset.PublicAccessNone, wantKnown: false,
			wantSummary: []string{"Workload deployment evidence is unavailable", "Deploy state: unknown"},
		},
		{
			name: "runs_image read failed: lineage not read, never absent", reads: runtimeReads{image: "img", runnersErr: errors.New("timeout")},
			exposure: edgesBySource{}, inventory: ecsOnly,
			wantState: asset.DeployUnknown, wantTier: asset.PublicAccessNone, wantKnown: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: scPkg}
			blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: scPkg, Type: "package"}}}}
			s := NewReadService(blast, nil, tc.exposure).WithRepositoryLineage(tc.reads)
			if tc.inventory != nil {
				s.WithWorkloadInventory(tc.inventory)
			}
			pack, err := s.Context(t.Context(), f)
			require.NoError(t, err)
			sc := pack.SupplyChain
			require.NotNil(t, sc)
			require.Equal(t, tc.wantState, sc.DeployState)
			var ids []string
			for _, w := range sc.Workloads {
				ids = append(ids, w.ID)
			}
			require.Equal(t, tc.wantWorkload, ids)
			require.Equal(t, tc.wantTier, pack.Exposure.EdgeTier)
			require.Equal(t, tc.wantKnown, pack.Exposure.EdgeKnown)
			require.Equal(t, tc.wantFacing, pack.Exposure.InternetFacing)
			for _, word := range tc.wantSummary {
				require.Contains(t, sc.Summary(), word)
			}
			if sc.DeployState == asset.DeployUnknown {
				require.NotContains(t, sc.Summary(), "No workload deployment link", "an unread lineage must not read as an empty one")
			}
		})
	}
}

// A gap is only ever stated for an inventory that was read: the zero value of
// a read never made is not "no workload inventory source exists", and a read
// that failed says so. A read beside a stated gap is reported unknown, never
// complete (ReportedWorkloadRead).
func TestPackageContext_InventoryGapIsOnlyStatedForAReadInventory(t *testing.T) {
	ecsRunner := asset.Edge{SrcID: "ecs-api", SrcType: "ecs_service", DstID: "img", EdgeType: "runs_image"}
	ecsOnly := fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1}}
	unreadEKS := fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1, Unread: []asset.UnreadRuntime{{ID: "arn:aws:eks:eu-west-1:111111111111:cluster/example"}}}}
	for _, tc := range []struct {
		name      string
		reads     runtimeReads
		inventory InventoryReader
		wantRead  LineageRead
		wantGap   string
	}{
		{"nothing found, an EKS cluster uninventoried", runtimeReads{image: "img"}, unreadEKS, LineageUnknown, "no workload inventory"},
		{"running, an EKS cluster uninventoried", runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}}, unreadEKS, LineageUnknown, "no workload inventory"},
		{"running, the inventory read failed", runtimeReads{image: "img", runners: []asset.Edge{ecsRunner}}, fakeInventoryReader{err: errors.New("ch down")}, LineageUnknown, "could not be read"},
		{"every runtime inventoried", runtimeReads{image: "img"}, ecsOnly, LineageComplete, ""},
		{"no inventory wired states no gap", runtimeReads{image: "img"}, nil, LineageComplete, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: scPkg}
			blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: scPkg, Type: "package"}}}}
			s := NewReadService(blast, nil, edgesBySource{}).WithRepositoryLineage(tc.reads)
			if tc.inventory != nil {
				s.WithWorkloadInventory(tc.inventory)
			}
			pack, err := s.Context(t.Context(), f)
			require.NoError(t, err)
			sc := pack.SupplyChain
			require.Equal(t, tc.wantRead, sc.ReportedWorkloadRead())
			if tc.wantGap == "" {
				require.Empty(t, sc.InventoryGap)
				return
			}
			require.Contains(t, sc.InventoryGap, tc.wantGap)
		})
	}
}

// The package's own exposed_to_internet read is skipped: it can never carry
// that edge, and reading it would report "none" for a package whose workloads
// are exposed.
func TestPackageContext_IgnoresThePackagesOwnExposureEdge(t *testing.T) {
	f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: scPkg}
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: scPkg, Type: "package"}}}}
	lineage := edgesBySource{scPkg: exposureOf(asset.PublicAccessConfirmed)}
	pack, err := NewReadService(blast, nil, lineage).Context(t.Context(), f)
	require.NoError(t, err)
	require.False(t, pack.Exposure.InternetFacing)
	require.False(t, pack.Exposure.EdgeKnown, "no lineage seam wired: exposure unmeasured, not read off the package")
}

// More workloads than the context lists: the sample is sorted by id, so an
// exposed workload past it was never inspected. That is a truncated read and
// unknown exposure, never a measured "none".
func TestPackageContext_WorkloadsPastTheCapAreNotReadAsUnexposed(t *testing.T) {
	var runners []asset.Edge
	for i := range maxWorkloads + 5 {
		runners = append(runners, asset.Edge{SrcID: fmt.Sprintf("w-%02d", i), SrcType: "ecs_service", DstID: "img", EdgeType: "runs_image"})
	}
	last := runners[len(runners)-1].SrcID
	f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: scPkg}
	blast := fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{{ID: scPkg, Type: "package"}}}}
	s := NewReadService(blast, nil, edgesBySource{last: exposureOf(asset.PublicAccessConfirmed)}).
		WithRepositoryLineage(runtimeReads{image: "img", runners: runners}).
		WithWorkloadInventory(fakeInventoryReader{inv: asset.WorkloadInventory{Sources: 1}})
	pack, err := s.Context(t.Context(), f)
	require.NoError(t, err)
	sc := pack.SupplyChain
	require.Len(t, sc.Workloads, maxWorkloads)
	require.Equal(t, LineageTruncated, sc.WorkloadRead)
	require.Equal(t, asset.DeployDeployed, sc.DeployState)
	require.False(t, pack.Exposure.EdgeKnown, "the exposed workload is beyond the cap: exposure is unmeasured")
	require.False(t, pack.Exposure.Measured())
	require.Contains(t, sc.Summary(), "The workload lookup was truncated")
}

func (edgesBySource) ExposureClaims(context.Context, []string) (map[string]string, error) {
	return nil, nil
}
