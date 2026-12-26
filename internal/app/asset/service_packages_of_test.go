package asset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func packagesFixture() *fakeRepo {
	f := newFakeRepo()
	f.assets["image/sha256:aaa"] = Asset{ID: "image/sha256:aaa", Type: "container_image", AccountID: "111122223333"}
	f.assets["vm/known"] = Asset{ID: "vm/known", Type: "ec2_instance", AccountID: "111122223333", Metadata: map[string]string{MetaPackageInventory: PackageInventorySSM, MetaPackageCVEMatchable: "true"}}
	f.assets["vm/nofeed"] = Asset{ID: "vm/nofeed", Type: "ec2_instance", AccountID: "111122223333",
		Metadata: map[string]string{MetaPackageInventory: PackageInventorySSM, MetaPackageCVEMatchable: "false", MetaPackageCVEGap: CVEGapNoAdvisorySource}}
	f.assets["vm/unknown"] = Asset{ID: "vm/unknown", Type: "ec2_instance", AccountID: "111122223333"}
	f.assets["bucket/1"] = Asset{ID: "bucket/1", Type: "s3_bucket", AccountID: "111122223333"}
	for _, runner := range []struct{ id, typ string }{{"image/sha256:aaa", "container_image"}, {"vm/known", "ec2_instance"}, {"vm/unknown", "ec2_instance"}, {"vm/nofeed", "ec2_instance"}} {
		f.addEdge(Edge{SrcID: runner.id, SrcType: runner.typ, DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	}
	return f
}

func TestPackagesOf_InventoryKnownness(t *testing.T) {
	svc := NewService(packagesFixture())
	for _, tc := range []struct {
		name, id string
		known    bool
	}{
		{"image with packages", "image/sha256:aaa", true},
		{"vm with a known inventory", "vm/known", true},
		{"vm with no recorded inventory", "vm/unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := svc.PackagesOf(context.Background(), tc.id, PackagesFilter{})
			require.NoError(t, err)
			require.Equal(t, []string{testPkgID}, p.PackageIDs)
			require.Equal(t, tc.known, p.InventoryKnown)
			require.False(t, p.Truncated)
		})
	}
}

func TestPackagesOf_CVEMatchable(t *testing.T) {
	svc := NewService(packagesFixture())
	for id, want := range map[string]bool{
		"image/sha256:aaa": true, // an image carries its gap as a coverage finding
		"vm/known":         true,
		"vm/nofeed":        false,
		"vm/unknown":       false,
	} {
		p, err := svc.PackagesOf(context.Background(), id, PackagesFilter{})
		require.NoError(t, err)
		require.Equal(t, want, p.CVEMatchable, id)
	}
	p, err := svc.PackagesOf(context.Background(), "vm/nofeed", PackagesFilter{})
	require.NoError(t, err)
	require.True(t, p.InventoryKnown, "a complete list on an OS without a feed is still a complete list")
	require.Equal(t, CVEGapNoAdvisorySource, p.CVEGap, "the gap travels with the list, so its reason can be named")
	p, err = svc.PackagesOf(context.Background(), "vm/known", PackagesFilter{})
	require.NoError(t, err)
	require.Empty(t, p.CVEGap)
}

// The frontend mirrors packageHostTypes as VM_TYPES; the lists must not drift.
func TestFrontendVMTypesMatch(t *testing.T) {
	src, err := os.ReadFile("../../../frontend/src/lib/locations.ts")
	require.NoError(t, err)
	m := regexp.MustCompile(`VM_TYPES = new Set\(\[([^\]]*)\]\)`).FindSubmatch(src)
	require.NotNil(t, m, "VM_TYPES not found in locations.ts")
	var fe []string
	for _, s := range regexp.MustCompile(`"([a-z_0-9]+)"`).FindAllSubmatch(m[1], -1) {
		fe = append(fe, string(s[1]))
	}
	var be []string
	for typ := range packageHostTypes {
		be = append(be, typ)
	}
	require.ElementsMatch(t, be, fe)
}

func TestPackagesOf_ImageWithoutPackagesIsNotKnown(t *testing.T) {
	f := packagesFixture()
	f.assets["image/sha256:empty"] = Asset{ID: "image/sha256:empty", Type: "container_image", AccountID: "111122223333"}
	p, err := NewService(f).PackagesOf(context.Background(), "image/sha256:empty", PackagesFilter{})
	require.NoError(t, err)
	require.Empty(t, p.PackageIDs)
	require.False(t, p.InventoryKnown, "an unscanned image and an empty one look alike in the graph")
}

func TestPackagesOf_Truncated(t *testing.T) {
	f := packagesFixture()
	for i := range MaxPackagesRead + 1 {
		f.addEdge(Edge{SrcID: "image/sha256:aaa", SrcType: "container_image", DstID: fmt.Sprintf("pkg:deb/d/p%d", i), DstType: "package", EdgeType: "runs_package"})
	}
	p, err := NewService(f).PackagesOf(context.Background(), "image/sha256:aaa", PackagesFilter{})
	require.NoError(t, err)
	require.Len(t, p.PackageIDs, MaxPackagesRead)
	require.True(t, p.Truncated)
}

func TestPackagesOf_Errors(t *testing.T) {
	ctx := context.Background()
	t.Run("read failure is an error", func(t *testing.T) {
		f := packagesFixture()
		f.packagesErr = errors.New("clickhouse down")
		_, err := NewService(f).PackagesOf(ctx, "image/sha256:aaa", PackagesFilter{})
		require.Error(t, err)
	})
	t.Run("unknown asset", func(t *testing.T) {
		_, err := NewService(packagesFixture()).PackagesOf(ctx, "nope", PackagesFilter{})
		require.ErrorIs(t, err, ErrNotFound)
	})
	t.Run("asset that runs no packages", func(t *testing.T) {
		_, err := NewService(packagesFixture()).PackagesOf(ctx, "bucket/1", PackagesFilter{})
		require.ErrorIs(t, err, ErrNoPackages)
	})
}

func TestPackagesOf_ScopedCallerSeesOnlyItsAccounts(t *testing.T) {
	svc := NewService(packagesFixture())
	in := PackagesFilter{AccountIn: []string{"111122223333"}}
	out := PackagesFilter{AccountIn: []string{"999900001111"}}

	_, err := svc.PackagesOf(context.Background(), "image/sha256:aaa", in)
	require.NoError(t, err)
	_, err = svc.PackagesOf(context.Background(), "image/sha256:aaa", out)
	require.ErrorIs(t, err, ErrNotFound, "an image of another account reads like an absent one")
	_, err = svc.PackagesOf(context.Background(), "vm/known", out)
	require.ErrorIs(t, err, ErrNotFound)

	f := packagesFixture()
	f.assets["image/sha256:noacct"] = Asset{ID: "image/sha256:noacct", Type: "container_image"}
	_, err = NewService(f).PackagesOf(context.Background(), "image/sha256:noacct", in)
	require.ErrorIs(t, err, ErrNotFound, "an asset with no account cannot be proven in scope")
}
