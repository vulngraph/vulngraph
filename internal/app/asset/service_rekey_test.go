package asset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A package re-keyed under its distro release is the same package: its
// release-scoped node keeps the first discovery of the node it was keyed by,
// so it does not show up in drift's new-asset feed or restart its age. A
// package with no predecessor, and any other asset, is new as before.
func TestIngest_RekeyedPackageKeepsItsFirstDiscovery(t *testing.T) {
	repo := newFakeRepo()
	svc := NewService(repo)
	ctx := context.Background()
	const legacy = "pkg:deb/debian/libexample1@1.0-1+deb12u1"
	firstSeen := time.Now().Add(-90 * 24 * time.Hour)
	require.NoError(t, svc.Ingest(ctx, []Asset{{ID: legacy, Type: "package", DiscoveredAt: firstSeen}}, nil))

	now := time.Now()
	require.NoError(t, svc.Ingest(ctx, []Asset{
		{ID: legacy + "?distro=debian-12", Type: "package", DiscoveredAt: now},
		{ID: legacy + "?distro=debian-11", Type: "package", DiscoveredAt: now},
		{ID: "pkg:deb/debian/libnew1@2.0-1?distro=debian-12", Type: "package", DiscoveredAt: now},
	}, nil))

	for _, release := range []string{"debian-12", "debian-11"} {
		got, err := svc.Get(ctx, legacy+"?distro="+release)
		require.NoError(t, err)
		require.WithinDuration(t, firstSeen, got.FirstDiscoveredAt, time.Second, "both releases a shared node split into keep it")
	}
	fresh, err := svc.Get(ctx, "pkg:deb/debian/libnew1@2.0-1?distro=debian-12")
	require.NoError(t, err)
	require.True(t, fresh.FirstDiscoveredAt.IsZero() || fresh.FirstDiscoveredAt.After(firstSeen.Add(time.Hour)),
		"a package with no predecessor is new")
}
