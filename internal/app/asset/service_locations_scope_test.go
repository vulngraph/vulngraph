package asset

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocations_ManyVMsDoNotCrowdOutImages(t *testing.T) {
	f := locationsFixture()
	for i := range 30 {
		f.addEdge(Edge{SrcID: fmt.Sprintf("vm/%d", i), SrcType: "ec2_instance", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	}
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{Limit: 2})
	require.NoError(t, err)
	require.Len(t, l.Images, 2)
	require.False(t, l.Truncated, "VMs are not images and do not count against the image limit")
	require.Equal(t, 30, l.OtherRunners)
	require.True(t, l.OtherRunnersKnown)
}

func TestLocations_ScopedCallerGetsNoOwnersNoVMCountAndScopedTruncation(t *testing.T) {
	f := locationsFixture()
	f.addEdge(Edge{SrcID: "vm/1", SrcType: "ec2_instance", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	svc := NewService(f)

	l, err := svc.Locations(context.Background(), testPkgID, LocationsFilter{AccountIn: []string{"111122223333"}})
	require.NoError(t, err)
	require.Len(t, l.Images, 1)
	require.Empty(t, l.Images[0].Owners, "repositories belong to no account, so a scoped caller is not shown them")
	require.True(t, l.OwnersWithheld)
	require.Zero(t, l.OtherRunners)
	require.False(t, l.OtherRunnersKnown, "VM runners cannot be limited to the caller's accounts")
	require.False(t, l.Truncated, "the other account's image is neither counted nor a reason to truncate")

	// Truncation is judged on in-scope images.
	for i := range 3 {
		id := fmt.Sprintf("image/sha256:ccc%d", i)
		f.assets[id] = Asset{ID: id, Name: "example/extra", Type: "container_image", AccountID: "111122223333"}
		f.addEdge(Edge{SrcID: id, SrcType: "container_image", DstID: testPkgID, DstType: "package", EdgeType: "runs_package"})
	}
	l, err = svc.Locations(context.Background(), testPkgID, LocationsFilter{AccountIn: []string{"111122223333"}, Limit: 2})
	require.NoError(t, err)
	require.Len(t, l.Images, 2)
	require.True(t, l.Truncated)
}
