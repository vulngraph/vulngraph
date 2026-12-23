package enrich

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const dsPkg = "pkg:deb/debian/curl@7.88.1"

type fakeInventory struct {
	inv   asset.WorkloadInventory
	err   error
	calls int
}

func (f *fakeInventory) WorkloadInventory(context.Context) (asset.WorkloadInventory, error) {
	f.calls++
	return f.inv, f.err
}

// ecsOnly is an estate whose only container runtime is an inventoried ECS cluster.
var ecsOnly = asset.WorkloadInventory{Sources: 1}

// uninventoriedEKS is an estate with an EKS cluster no Kubernetes connector reads.
var uninventoriedEKS = asset.WorkloadInventory{
	Sources: 1,
	Unread:  []asset.UnreadRuntime{{ID: "arn:aws:eks:eu-west-1:111111111111:cluster/prod", Type: "eks_cluster", AccountID: "111111111111"}},
}

// imageGraph is pkg ← runs_package ← img, with optional runs_image runners.
func imageGraph(runners ...asset.Edge) fakeLineage {
	g := fakeLineage{
		into: map[string][]asset.Edge{dsPkg: {{SrcID: "img", SrcType: "container_image", DstID: dsPkg, EdgeType: "runs_package"}}},
		from: map[string][]asset.Edge{},
	}
	g.into["img"] = append(g.into["img"], runners...)
	return g
}

func ecsRunner() asset.Edge {
	return asset.Edge{SrcID: "ecs-api", SrcType: "ecs_service", DstID: "img", DstType: "container_image", EdgeType: "runs_image"}
}

func TestPackageDeployState(t *testing.T) {
	tests := []struct {
		name  string
		graph fakeLineage
		inv   *fakeInventory
		want  asset.DeployState
	}{
		{"ECS service runs the image", imageGraph(ecsRunner()), &fakeInventory{inv: uninventoriedEKS}, asset.DeployDeployed},
		{"no workload, an EKS cluster without a Kubernetes connector", imageGraph(), &fakeInventory{inv: uninventoriedEKS}, asset.DeployUnknown},
		{"no workload, only an inventoried ECS cluster", imageGraph(), &fakeInventory{inv: ecsOnly}, asset.DeployAbsent},
		{"no workload, no inventory source at all", imageGraph(), &fakeInventory{}, asset.DeployUnknown},
		{"no workload, inventory read failed", imageGraph(), &fakeInventory{err: errors.New("ch down")}, asset.DeployUnknown},
		{"no workload, no inventory wired", imageGraph(), nil, asset.DeployUnknown},
		{"package linked to nothing", fakeLineage{}, &fakeInventory{inv: ecsOnly}, asset.DeployUnknown},
		{"only a repository dependency, no deployment", fakeLineage{into: map[string][]asset.Edge{
			dsPkg: {{SrcID: "org/web", DstID: dsPkg, EdgeType: "depends_on"}},
		}}, &fakeInventory{inv: ecsOnly}, asset.DeployUnknown},
		{"VM inventory runs the package", fakeLineage{into: map[string][]asset.Edge{
			dsPkg: {{SrcID: "i-1", SrcType: "ec2_instance", DstID: dsPkg, EdgeType: "runs_package"}},
		}}, &fakeInventory{inv: ecsOnly}, asset.DeployDeployed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := SupplyChainExposure{Graph: tc.graph}
			if tc.inv != nil {
				s.Inventory = tc.inv
			}
			got, _, err := s.PackageDeployState(context.Background(), dsPkg)
			if tc.inv != nil && tc.inv.err != nil {
				require.Error(t, err, "an unreadable inventory is an error, never an empty one")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// staleLineage drops runs_image edges older than the freshness window, the way
// graphschema.EdgeFreshnessCond does in the lineage reads.
type staleLineage struct {
	fakeLineage
	stale map[string]bool
}

func (s staleLineage) LineageSources(ctx context.Context, ids []string, typ string, limit int) ([]asset.Edge, bool, error) {
	edges, truncated, err := s.fakeLineage.LineageSources(ctx, ids, typ, limit)
	var fresh []asset.Edge
	for _, e := range edges {
		if typ != "runs_image" || !s.stale[e.SrcID] {
			fresh = append(fresh, e)
		}
	}
	return fresh, truncated, err
}

func TestPackageDeployState_StaleRunsImageEdgeDoesNotCount(t *testing.T) {
	g := staleLineage{fakeLineage: imageGraph(ecsRunner()), stale: map[string]bool{"ecs-api": true}}
	got, _, err := SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: ecsOnly}}.PackageDeployState(context.Background(), dsPkg)
	require.NoError(t, err)
	require.Equal(t, asset.DeployAbsent, got, "a lapsed edge is not a running workload")

	got, _, err = SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: uninventoriedEKS}}.PackageDeployState(context.Background(), dsPkg)
	require.NoError(t, err)
	require.Equal(t, asset.DeployUnknown, got, "and with an uninventoried runtime it cannot prove absence either")
}

func TestPackageDeployState_TruncatedWalkIsNeverAbsent(t *testing.T) {
	g := fakeLineage{into: map[string][]asset.Edge{}}
	for i := range maxSupplyChainImages + 1 {
		g.into[dsPkg] = append(g.into[dsPkg], asset.Edge{SrcID: "img-" + string(rune('a'+i%26)) + string(rune('a'+i/26)), SrcType: "container_image", DstID: dsPkg, EdgeType: "runs_package"})
	}
	got, _, err := SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: ecsOnly}}.PackageDeployState(context.Background(), dsPkg)
	require.NoError(t, err)
	require.Equal(t, asset.DeployUnknown, got)
}

func TestSupplyChainExposure_UnknownDeployStateFactor(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: dsPkg, Severity: finding.SeverityCritical}

	factor, applied, err := SupplyChainExposure{Graph: imageGraph(), Inventory: &fakeInventory{inv: uninventoriedEKS}}.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, unknownDeployPoints, factor.Points)
	require.Zero(t, factor.Floor, "unknown earns points, never a floor")
	require.Contains(t, factor.Detail, "1 container runtime has no workload inventory (1 eks_cluster)")

	// A critical (base 40) with an unread lineage reaches the pipeline band.
	score := Aggregate([]Factor{{Source: sourceBaseSeverity, Points: 40}, factor})
	require.Equal(t, BandPipeline, score.Band)

	// Proven absent contributes nothing: the critical stays in monitor.
	_, applied, err = SupplyChainExposure{Graph: imageGraph(), Inventory: &fakeInventory{inv: ecsOnly}}.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.False(t, applied)
	score = Aggregate([]Factor{{Source: sourceBaseSeverity, Points: 40}})
	require.Equal(t, BandMonitor, score.Band)

	// A package with no image lineage is not scored on the doubt: it keeps the
	// scoring it had before deploy state existed.
	_, applied, err = SupplyChainExposure{Graph: fakeLineage{}, Inventory: &fakeInventory{inv: uninventoriedEKS}}.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.False(t, applied)

	// A failed inventory read fails the evaluation instead of passing as absent.
	_, _, err = SupplyChainExposure{Graph: imageGraph(), Inventory: &fakeInventory{err: errors.New("ch down")}}.Evaluate(context.Background(), f)
	require.Error(t, err)
}

type fakeDeployState struct {
	state asset.DeployState
	err   error
}

func (f fakeDeployState) PackageDeployState(context.Context, string) (asset.DeployState, asset.WorkloadInventory, error) {
	return f.state, asset.WorkloadInventory{}, f.err
}

func TestKEV_FloorFollowsDeployState(t *testing.T) {
	pkg := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: dsPkg, KnownExploited: true, CheckID: "CVE-2024-0001"}
	tests := []struct {
		name      string
		kev       KEV
		f         finding.Finding
		wantFloor int
	}{
		{"deployed pages", KEV{Deploy: fakeDeployState{state: asset.DeployDeployed}}, pkg, ThresholdPage},
		{"unknown pages", KEV{Deploy: fakeDeployState{state: asset.DeployUnknown}}, pkg, ThresholdPage},
		{"proven absent floors to high", KEV{Deploy: fakeDeployState{state: asset.DeployAbsent}}, pkg, ThresholdHigh},
		{"no provider wired keeps the page floor", KEV{}, pkg, ThresholdPage},
		{"a non-package KEV finding is never state-gated", KEV{Deploy: fakeDeployState{state: asset.DeployAbsent}},
			finding.Finding{Source: "cspm", ResourceType: "ec2_instance", KnownExploited: true}, ThresholdPage},
		{"a malicious package is never state-gated", KEV{Deploy: fakeDeployState{state: asset.DeployAbsent}},
			finding.Finding{Source: "supply_chain", ResourceType: "package", CheckID: "MAL-2024-1", KnownExploited: true}, ThresholdPage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			factor, applied, err := tc.kev.Evaluate(context.Background(), tc.f)
			require.NoError(t, err)
			require.True(t, applied)
			require.Equal(t, 30, factor.Points)
			require.Equal(t, tc.wantFloor, factor.Floor)
		})
	}

	factor, applied, err := KEV{Deploy: fakeDeployState{err: errors.New("ch down")}}.Evaluate(context.Background(), pkg)
	require.Error(t, err, "an unreadable deploy state is reported unmeasured")
	require.True(t, applied, "and unknown pages: the factor is kept")
	require.Equal(t, ThresholdPage, factor.Floor)
}

// The audit's shape end to end: a KEV package held only by a registry-only image
// pages unless every runtime is inventoried, and a deployed one still pages.
func TestKEVRegistryOnlyImage_BandByDeployState(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: dsPkg, KnownExploited: true, Severity: finding.SeverityCritical}
	band := func(g fakeLineage, inv asset.WorkloadInventory) Band {
		s := SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: inv}}
		var factors []Factor
		for _, src := range []Source{BaseSeverity{}, KEV{Deploy: s}, s} {
			factor, applied, err := src.Evaluate(context.Background(), f)
			require.NoError(t, err)
			if applied {
				factors = append(factors, factor)
			}
		}
		return Aggregate(factors).Band
	}
	require.Equal(t, BandPage, band(imageGraph(), uninventoriedEKS), "unknown deploy state keeps the page")
	require.Equal(t, BandHigh, band(imageGraph(), ecsOnly), "proven absent is fixed soon, not paged")
	require.Equal(t, BandPage, band(imageGraph(ecsRunner()), ecsOnly), "a running workload pages")
}

// countingLineage counts the lineage reads a pass makes.
type countingLineage struct {
	fakeLineage
	mu    sync.Mutex
	reads int
}

func (c *countingLineage) LineageSources(ctx context.Context, ids []string, typ string, limit int) ([]asset.Edge, bool, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.fakeLineage.LineageSources(ctx, ids, typ, limit)
}

// The supply-chain factor and the KEV floor share one lineage walk per pass.
func TestDeployWalkIsSharedWithinOnePass(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: dsPkg, KnownExploited: true}
	walk := func(ctx context.Context) int {
		g := &countingLineage{fakeLineage: imageGraph()}
		s := SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: ecsOnly}}
		for _, src := range []Source{KEV{Deploy: s}, s} {
			_, _, err := src.Evaluate(ctx, f)
			require.NoError(t, err)
		}
		return g.reads
	}
	alone := walk(context.Background())
	shared := walk(withDeployMemo(context.Background()))
	require.Less(t, shared, alone)
	require.Equal(t, alone/2, shared, "two sources, one walk")
}
