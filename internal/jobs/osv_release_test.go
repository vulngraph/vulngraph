package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// legacyBrotli is the node the audit found shared by an image whose release
// was lost and a Debian 12 image; qualifiedBrotli is the Debian 12 image's
// node now that the release is part of the purl.
const (
	legacyBrotli    = "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1"
	qualifiedBrotli = "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1?distro=debian-12"
)

// The release-less node is never asked, and what an earlier run raised on it
// by matching every Debian release at once is withdrawn — not fixed (nothing
// changed on the package) and not resource_gone (it still runs) — once
// nothing on a read release still runs the node. A Debian 12 host not yet
// re-read onto its release-scoped node keeps the findings until it is.
func TestOSVWorker_ReleaseLessPackageIsWithdrawnNotMatched(t *testing.T) {
	lostImage := "image/sha256:lost"
	coverage := finding.Finding{ID: imagevuln.OSCoverageFindingID("sha256:lost"), Source: "supply_chain", Type: "coverage",
		ResourceType: "container_image", ResourceID: lostImage, CheckID: "imagevuln-os-packages-unmatchable",
		Metadata: map[string]string{asset.MetaPackageEcosystem: "Debian", asset.MetaPackageCVEGap: asset.CVEGapScanIncomplete}}
	host := vm("i-0example", "", depNow)
	host.Metadata[asset.MetaPackageEcosystem] = "Debian:12"
	for _, tc := range []struct {
		name    string
		runners []asset.PackageRunner
		want    map[string]finding.ResolutionReason
	}{
		{"only the lost-release image runs it", []asset.PackageRunner{
			{PackageID: legacyBrotli, RunnerID: lostImage, RunnerType: "container_image", EdgeType: "runs_package", EdgeAt: depNow, InventoryAt: depNow},
		}, map[string]finding.ResolutionReason{"false-kev": finding.ReasonWithdrawn, "other": finding.ReasonFixed}},
		{"a Debian 12 host still runs it", []asset.PackageRunner{
			{PackageID: legacyBrotli, RunnerID: lostImage, RunnerType: "container_image", EdgeType: "runs_package", EdgeAt: depNow, InventoryAt: depNow},
			{PackageID: legacyBrotli, RunnerID: host.ID, RunnerType: "ec2_instance", EdgeType: "runs_package", EdgeAt: depNow, InventoryAt: depNow},
		}, map[string]finding.ResolutionReason{"other": finding.ReasonFixed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeFindingStore{list: []finding.Finding{
				{ID: "false-kev", Source: "supply_chain", ResourceType: "package", ResourceID: legacyBrotli, CheckID: "CVE-2026-0001",
					LastRecordedAt: time.Now().Add(-24 * time.Hour)},
				{ID: "other", Source: "supply_chain", ResourceType: "package", ResourceID: qualifiedBrotli, CheckID: "CVE-2026-0002",
					LastRecordedAt: time.Now().Add(-24 * time.Hour)},
				coverage,
			}}
			q := &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}}
			legacy := pkgAsset(legacyBrotli, "Debian", "libbrotli1", "1.0.9-2+deb12u1")
			legacy.Metadata[pkginventory.MetaSourcePackage] = "brotli"
			qualified := pkgAsset(qualifiedBrotli, "Debian:12", "libbrotli1", "1.0.9-2+deb12u1")
			qualified.Metadata[pkginventory.MetaSourcePackage] = "brotli"
			dep := &fakeDepartures{runners: tc.runners, assets: map[string]asset.Asset{
				lostImage: {ID: lostImage, Type: "container_image", LastSeen: depNow}, host.ID: host}}
			w := &OSVWorker{querier: q, assets: &fakePackageStore{assets: []asset.Asset{legacy, qualified}}, findings: store,
				departures: dep.readers(), rekey: rekeyCarry{carrier: newFakeSupersessionStore(map[string]map[string]string{}), findings: store}}

			require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
			require.Equal(t, []osv.Package{{Ecosystem: "Debian:12", Name: "brotli", Version: "1.0.9-2+deb12u1"}}, q.queried,
				"the release-less ecosystem is never asked")
			require.Equal(t, tc.want, store.reasons)
		})
	}
}

// The node a Debian 12 image wrote before its release joined the purl leaves
// the inventory once the image is rescanned onto the release-scoped node. Its
// proven departure is a re-key, not a removal: withdrawn, never resource_gone
// or fixed. A departure with no release-scoped successor stays resource_gone,
// and one whose runners are not accounted for stays open.
func TestOSVWorker_RekeyedPackageDepartureIsWithdrawn(t *testing.T) {
	const removed = "pkg:deb/debian/curl@7.88.1-10+deb12u5"
	store := &fakeFindingStore{list: []finding.Finding{
		{ID: "rekeyed", Source: "supply_chain", ResourceType: "package", ResourceID: legacyBrotli, CheckID: "CVE-2026-0001",
			LastRecordedAt: lapsedAt},
		{ID: "removed", Source: "supply_chain", ResourceType: "package", ResourceID: removed, CheckID: "CVE-2026-0003",
			LastRecordedAt: lapsedAt},
	}}
	live := pkgAsset(qualifiedBrotli, "Debian:12", "libbrotli1", "1.0.9-2+deb12u1")
	live.Metadata[pkginventory.MetaSourcePackage] = "brotli"
	w := &OSVWorker{
		querier:    &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}},
		assets:     &fakePackageStore{assets: []asset.Asset{live}},
		findings:   store,
		departures: goneEvidence(legacyBrotli, removed).readers(),
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, map[string]finding.ResolutionReason{
		"rekeyed": finding.ReasonWithdrawn,
		"removed": finding.ReasonResourceGone,
	}, store.reasons)

	// Unaccounted runners withhold a re-keyed departure like any other.
	store.reasons, store.resolved = nil, nil
	w.departures = (&fakeDepartures{runners: []asset.PackageRunner{unobserved(legacyBrotli, "i-1")},
		assets: map[string]asset.Asset{"i-1": vm("i-1", "", depNow)}}).readers()
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.NotContains(t, store.reasons, "rekeyed")
}

// A partly read image is re-stamped every sweep. Once a scan wrote its
// release-scoped edge, its old edge to the pre-release node must not be
// re-stamped with it, or the old node never departs.
func TestWithoutRekeyedEdges(t *testing.T) {
	edge := func(src, dst string) asset.Edge {
		return asset.Edge{SrcID: src, DstID: dst, EdgeType: "runs_package"}
	}
	got := withoutRekeyedEdges([]asset.Edge{
		edge("image/sha256:a", legacyBrotli),
		edge("image/sha256:a", qualifiedBrotli),
		edge("image/sha256:b", legacyBrotli), // b has no release-scoped edge: its last scan's view
		edge("image/sha256:a", "pkg:npm/lodash@4.17.21"),
	})
	require.Equal(t, []asset.Edge{
		edge("image/sha256:a", qualifiedBrotli),
		edge("image/sha256:b", legacyBrotli),
		edge("image/sha256:a", "pkg:npm/lodash@4.17.21"),
	}, got)
}

func TestSplitRekeyed(t *testing.T) {
	inv := packageInventory{ids: map[string]bool{qualifiedBrotli: true, "pkg:npm/lodash@4.17.21": true}}
	gone := []finding.Finding{
		{ID: "a", ResourceID: legacyBrotli},
		{ID: "b", ResourceID: "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1?distro=debian-11"},
		{ID: "c", ResourceID: "pkg:npm/lodash@4.17.20"},
	}
	rekeyed, rest := splitRekeyed(gone, inv)
	require.Equal(t, []finding.Finding{gone[0]}, rekeyed)
	require.Equal(t, []finding.Finding{gone[1], gone[2]}, rest, "a release-scoped node that left is a real departure")
	r, g := splitRekeyed(nil, inv)
	require.Empty(t, r)
	require.Empty(t, g)
}
