package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/diskscan"
)

func TestDiskScanActor(t *testing.T) {
	admin := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Role: auth.RoleAdmin})
	viewer := auth.ContextWithUser(context.Background(), auth.User{ID: "u2", Role: auth.RoleViewer})
	viaKey := auth.ContextWithAPIKey(admin, auth.APIKeyRecord{ID: "k1", UserID: "u1"})

	require.Equal(t, diskscan.Actor{ID: "u1", Admin: true}, diskScanActor(admin))
	require.Equal(t, diskscan.Actor{ID: "u2"}, diskScanActor(viewer))
	require.Equal(t, diskscan.Actor{ID: "u1", Admin: true, ViaAPIKey: true}, diskScanActor(viaKey))
	require.False(t, diskScanActor(context.Background()).Admin, "no identity is never an admin")
}

func TestMapConnectorErr(t *testing.T) {
	cases := map[error]error{
		connector.ErrNotFound:             diskscan.ErrNotFound,
		connector.ErrDiskScanForbidden:    diskscan.ErrForbidden,
		connector.ErrDiskScanInvalidMode:  diskscan.ErrInvalid,
		connector.ErrDiskScanConfirmation: diskscan.ErrConfirmation,
		connector.ErrDiskScanUnsupported:  diskscan.ErrUnsupported,
		connector.ErrDiskScanRoleMissing:  diskscan.ErrRoleMissing,
		connector.ErrDiskScanRoleShared:   diskscan.ErrRoleShared,
	}
	for in, want := range cases {
		require.ErrorIs(t, mapConnectorErr(in), want, in.Error())
	}
	other := errors.New("db down")
	require.Equal(t, other, mapConnectorErr(other))
}

type stubAssetGet struct{ a asset.Asset }

func (s stubAssetGet) Get(context.Context, string) (asset.Asset, error) { return s.a, nil }

type stubAssetState struct{ called *bool }

func (s stubAssetState) AssetState(context.Context, string, string, string) (string, string, error) {
	*s.called = true
	return diskscan.AssetScanned, "", nil
}

// A security group answered "disk scanning is off for this VM's connector":
// an asset with no disk is refused before its disk scan state is read.
func TestDiskScanStamps_RefusesANonVM(t *testing.T) {
	called := false
	sg := diskScanStamps{assets: stubAssetGet{asset.Asset{ID: "sg-1", Type: "security_group"}}, scans: stubAssetState{&called}}
	_, _, err := sg.DiskScanStamp(context.Background(), "sg-1")
	require.ErrorIs(t, err, diskscan.ErrNotVM)
	require.False(t, called, "a non-VM's disk scan state is never read")

	vm := diskScanStamps{assets: stubAssetGet{asset.Asset{ID: "i-1", Type: "ec2_instance"}}, scans: stubAssetState{&called}}
	state, _, err := vm.DiskScanStamp(context.Background(), "i-1")
	require.NoError(t, err)
	require.Equal(t, diskscan.AssetScanned, state)
	require.True(t, called)
}
