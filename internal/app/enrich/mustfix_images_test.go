package enrich

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A package the Where card shows shipped in 1-19 images read "no container
// image, VM or repository lineage reaches it": the reach node was missing, so
// the image path never counted. Shipped in images that no workload is known to
// run is its own unknown, and says how many. A package no image ships keeps
// the no-lineage reason.
func TestSupplyChainMustFix_ShippedInImagesNoneKnownToRun(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/debian/openssl@3.0.11", CheckID: "CVE-2026-0002"}
	run := func(sc SupplyChainReachProvider) (string, string) {
		return assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, sc, nil, nil, time.Now())
	}

	class, reason := run(fakeSupplyChainReach{images: 6})
	require.Empty(t, class)
	require.Equal(t, "unknown: shipped in 6 container images, none known to run, so whether anything reachable from outside runs it is unmeasured", reason)
	require.NotContains(t, reason, "no container image")

	_, reason = run(fakeSupplyChainReach{images: 1})
	require.Contains(t, reason, "shipped in 1 container image,")
	_, reason = run(fakeSupplyChainReach{images: 500, imagesAtLeast: true})
	require.Contains(t, reason, "shipped in at least 500 container images")

	_, reason = run(fakeSupplyChainReach{})
	require.Equal(t, unknownDeploymentDetail, reason)

	// A failed lineage read learned nothing: never "no lineage reaches it".
	_, reason = run(fakeSupplyChainReach{err: errors.New("clickhouse down"), images: 6})
	require.Equal(t, unknownLineageUnread, reason)
	_, reason = run(nil)
	require.Equal(t, unknownLineageUnavailable, reason)

	r := unknownImagesNotRunning(3, false)
	require.False(t, ReachabilityEvidenced(MustFixElevated, r), "an unknown is no reach evidence")
	require.NotContains(t, r, "internet")
}

// The real lineage reader counts the images that ship a package even when no
// workload runs them and the package node has no reach of its own.
func TestPackageImages_CountsImagesNoWorkloadRuns(t *testing.T) {
	const pkg = "pkg:deb/debian/openssl@3.0.11-1~deb12u1"
	unrun := containerWorkloadLineage(pkg, "image/sha256:abc", "arn:aws:ecs:eu-west-1:1:service/prod/worker", false)
	delete(unrun.into, "image/sha256:abc")
	sc := SupplyChainExposure{Graph: unrun, Inventory: &fakeInventory{inv: asset.WorkloadInventory{Sources: 1}}}
	n, atLeast, err := sc.PackageImages(t.Context(), pkg)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.False(t, atLeast)

	f := finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: pkg, CheckID: "CVE-2023-0286"}
	_, reason := assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, sc, nil, nil, time.Now())
	require.Contains(t, reason, "shipped in 1 container image, none known to run")
}
