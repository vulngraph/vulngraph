package respond

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// gatedBlast walks only once the dependents read has started, and fails the
// walk otherwise: a Context that read the dependents after the walk would
// report the walk unmeasured.
type gatedBlast struct{ depsRead <-chan struct{} }

func (g gatedBlast) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	select {
	case <-g.depsRead:
		return asset.BlastRadius{Assets: []asset.Asset{{ID: "i-1", Type: "k8s_pod"}}}, nil
	case <-time.After(5 * time.Second):
		return asset.BlastRadius{}, errors.New("the dependents read waited for the walk")
	}
}

func (gatedBlast) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

// signallingLineage closes depsRead when the dependents read starts.
type signallingLineage struct {
	fakeLineage
	depsRead chan struct{}
}

func (l signallingLineage) EdgesIntoTypes(ctx context.Context, id string, types []string) ([]asset.Edge, error) {
	close(l.depsRead)
	return l.fakeLineage.EdgesIntoTypes(ctx, id, types)
}

func TestContext_OverlapsTheWalkWithTheFindingReads(t *testing.T) {
	depsRead := make(chan struct{})
	svc := packSvc()
	svc.blast = gatedBlast{depsRead: depsRead}
	svc.lineage = signallingLineage{depsRead: depsRead}

	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"})
	require.NoError(t, err)
	require.True(t, pack.Blast.Known, "the walk ran while the dependents were read")
	require.True(t, pack.Impact.DependentsKnown)
}

// panickingLineage panics on every read.
type panickingLineage struct{}

func (panickingLineage) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	panic("edges into")
}

func (panickingLineage) EdgesIntoTypes(context.Context, string, []string) ([]asset.Edge, error) {
	panic("edges into types")
}

func (panickingLineage) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	panic("exposure")
}

// A read that panics reports its evidence unknown, never as a measured
// "nothing depends on it" or "not exposed", and the pack is still built.
func TestBuildContextPack_PanickingReadIsUnknown(t *testing.T) {
	svc := packSvc()
	svc.lineage = panickingLineage{}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "prod/pod/x", Type: "k8s_pod"}}}

	for name, build := range map[string]func() ContextPack{
		"build": func() ContextPack {
			return svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "prod/pod/x"}, br, true, nil, false)
		},
		"context": func() ContextPack {
			svc.blast = fakeBlastRadius{br: br}
			pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", ResourceID: "prod/pod/x"})
			require.NoError(t, err)
			return pack
		},
	} {
		t.Run(name, func(t *testing.T) {
			pack := build()
			require.False(t, pack.Impact.DependentsKnown)
			require.False(t, pack.Exposure.EdgeKnown)
			require.Equal(t, asset.ExposureUnknownReadFailed, pack.Exposure.EdgeUnknown)
			require.Empty(t, pack.Provenance.SourceRepo)
		})
	}
}

// A supply-chain finding whose lineage read panics keeps an unread path:
// every read unavailable and the deploy state unknown.
func TestBuildContextPack_PanickingSupplyChainIsUnread(t *testing.T) {
	svc := packSvc()
	svc.repoLineage = panickingRepoLineage{}
	f := finding.Finding{ID: "f1", Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:npm/left-pad@1.0.0"}
	pack := svc.buildContextPack(context.Background(), f, asset.BlastRadius{}, false, nil, false)
	require.NotNil(t, pack.SupplyChain)
	require.Equal(t, LineageUnavailable, pack.SupplyChain.RepoRead)
	require.Equal(t, LineageUnavailable, pack.SupplyChain.WorkloadRead)
	require.Equal(t, asset.DeployUnknown, pack.SupplyChain.DeployState)
}

// panickingRepoLineage panics on every read.
type panickingRepoLineage struct{}

func (panickingRepoLineage) LineageSources(context.Context, []string, string, int) ([]asset.Edge, bool, error) {
	panic("lineage sources")
}

func (panickingRepoLineage) LineageTargets(context.Context, []string, string, int) ([]asset.Edge, bool, error) {
	panic("lineage targets")
}

func (panickingRepoLineage) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	panic("sbom coverage")
}

func (panickingLineage) ExposureClaims(context.Context, []string) (map[string]string, error) {
	return nil, nil
}

func TestSupplyChainImageHasNoPackageLineage(t *testing.T) {
	svc := packSvc()
	f := finding.Finding{ID: "image-finding", Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/example"}
	pack := svc.buildContextPack(context.Background(), f, asset.BlastRadius{}, false, nil, false)
	require.Nil(t, pack.SupplyChain)
	require.Nil(t, unreadPackInputs(f).supply)
}
