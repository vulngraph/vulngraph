package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/nodejs"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
)

type fakeNodeFeed struct {
	advisories []nodejs.Advisory
	err        error
}

func TestOSVReconcileDoesNotResolveNodeFeedFindings(t *testing.T) {
	purl := "pkg:generic/nodejs/node@24.14.0"
	stale := finding.Finding{ID: "old", Source: "supply_chain", ResourceType: "package", ResourceID: purl,
		LastRecordedAt: time.Now().Add(-time.Hour), Metadata: map[string]string{"advisory_source": "nodejs"}}
	store := &fakeFindingStore{list: []finding.Finding{stale}}
	w := &OSVWorker{findings: store, departures: goneEvidence(purl).readers()}
	inv := packageInventory{ids: map[string]bool{"pkg:npm/example@1.0.0": true}, listedAt: time.Now()}
	_, _, err := w.reconcileSupplyChain(context.Background(), inv, reconcileScope{}, nil)
	require.NoError(t, err)
	require.Empty(t, store.resolved)
}

func TestNodeRuntimeIsNotAnOSVQuery(t *testing.T) {
	_, state := osv.QueryFor(map[string]string{"ecosystem": "Node.js", "package": "node", "version": "24.14.0"})
	require.Equal(t, asset.AdvisoryOtherFeed, state)
}

func (f fakeNodeFeed) Fetch(context.Context) ([]nodejs.Advisory, error) { return f.advisories, f.err }

func TestNodeLastPackageDepartureResolves(t *testing.T) {
	purl := "pkg:generic/nodejs/node@24.14.0"
	stale := finding.Finding{ID: "gone", Source: "supply_chain", ResourceType: "package", ResourceID: purl,
		LastRecordedAt: time.Now().Add(-time.Hour), Metadata: map[string]string{"advisory_source": "nodejs"}}
	store := &fakeFindingStore{list: []finding.Finding{stale}}
	w := &DistroAdvisoryWorker{node: fakeNodeFeed{err: errors.New("must not fetch")}, assets: &fakePackageStore{assets: []asset.Asset{
		pkgAsset("pkg:npm/example@1.0.0", "npm", "example", "1.0.0"),
	}}, findings: store,
		departures: goneEvidence(purl).readers()}
	require.NoError(t, w.refreshNode(context.Background()))
	require.Equal(t, finding.ReasonResourceGone, store.reasons["gone"])
}

func TestNodeUnfixedAdvisoryOmitsFixedMetadata(t *testing.T) {
	advs, err := nodejs.Parse(strings.NewReader(`{"1":{"vulnerable":"24.x"}}`))
	require.NoError(t, err)
	got, err := matchNodeAdvisories([]distroPkg{{purl: "pkg:generic/nodejs/node@24.1.0", name: "node", version: "24.1.0"}}, advs, time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotContains(t, got[0].Metadata, "fixed_version")
	require.NotContains(t, got[0].Metadata, "fixed_package")
}

func TestNodeAdvisoryRefresh(t *testing.T) {
	advs, err := nodejs.Parse(strings.NewReader(`{"1":{"cve":["CVE-2026-111497"],"vulnerable":"22.x || 24.x || 26.x","patched":"^22.23.4 || ^24.22.1 || ^26.12.1","severity":"high"}}`))
	require.NoError(t, err)
	purl := "pkg:generic/nodejs/node@24.14.0"
	store := &fakeFindingStore{}
	w := &DistroAdvisoryWorker{node: fakeNodeFeed{advisories: advs}, assets: &fakePackageStore{assets: []asset.Asset{pkgAsset(purl, "Node.js", "node", "24.14.0")}}, findings: store}
	require.NoError(t, w.refreshNode(context.Background()))
	require.Len(t, store.recorded, 1)
	f := store.recorded[0]
	require.Equal(t, "supply_chain", f.Source)
	require.Equal(t, "vulnerable_dependency", f.Type)
	require.Equal(t, "CVE-2026-111497", f.CheckID)
	require.Equal(t, purl, f.ResourceID)
	require.Equal(t, "24.22.1", f.Metadata["fixed_version"])
	require.Equal(t, "node", f.Metadata["fixed_package"])

	stale := finding.Finding{ID: "old", Source: "supply_chain", ResourceType: "package", ResourceID: purl, Metadata: map[string]string{"advisory_source": "nodejs"}}
	store = &fakeFindingStore{list: []finding.Finding{stale}}
	w.findings, w.node = store, fakeNodeFeed{err: errors.New("unavailable")}
	require.Error(t, w.refreshNode(context.Background()))
	require.Empty(t, store.resolved)

	store = &fakeFindingStore{list: []finding.Finding{stale}}
	narrowed, err := nodejs.Parse(strings.NewReader(`{"1":{"vulnerable":"22.x","patched":"^22.23.4"}}`))
	require.NoError(t, err)
	w.findings, w.node = store, fakeNodeFeed{advisories: narrowed}
	require.NoError(t, w.refreshNode(context.Background()))
	require.Len(t, store.resolved, 1)
}
