package demo

import (
	"context"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/diskscan"
)

func scanVolume(t *testing.T, volumeID string) diskscan.DiskResult {
	t.Helper()
	ctx := context.Background()
	p := NewDiskProvider()
	snaps, err := p.ListReusable(ctx, diskscan.VolumeRef{Provider: DiskProviderName, VolumeID: volumeID})
	require.NoError(t, err)
	require.Len(t, snaps, 1)
	src, err := p.Open(ctx, snaps[0])
	require.NoError(t, err)
	defer func() { _ = src.Close() }()
	res, err := diskscan.ScanDisk(ctx, src, diskscan.Limits{})
	require.NoError(t, err)
	return res
}

// The bundled disk goes through the real scanner, not a canned answer.
func TestDiskProvider_DebianImageIsReadByTheRealScanner(t *testing.T) {
	res := scanVolume(t, DiskVolumeDebian)
	require.True(t, res.InventoryKnown, "gap %q", res.Gap)
	assert.Equal(t, "Debian:12", res.Ecosystem)
	var got []string
	for _, p := range res.Packages {
		got = append(got, p.Name+"="+p.Version)
	}
	assert.ElementsMatch(t, []string{
		"base-files=12.4+deb12u5", "bash=5.2.15-2+b2", "libssl3=3.0.11-1~deb12u2", "zlib1g=1:1.2.13.dfsg-1",
	}, got)
}

// An encrypted volume is a gap with no packages, never an empty clean inventory.
func TestDiskProvider_EncryptedImageIsAGapWithNoPackages(t *testing.T) {
	res := scanVolume(t, DiskVolumeEncrypted)
	require.False(t, res.InventoryKnown)
	assert.Equal(t, diskscan.GapEncryptedNoKey, res.Gap)
	assert.Empty(t, res.Packages)

	snaps, err := NewDiskProvider().ListReusable(context.Background(), diskscan.VolumeRef{VolumeID: DiskVolumeEncrypted})
	require.NoError(t, err)
	assert.True(t, snaps[0].Encrypted)
}

// Any other volume has no snapshot, so the volume job records no_snapshot_available.
func TestDiskProvider_OtherVolumesHaveNoSnapshot(t *testing.T) {
	for _, id := range []string{"", "vol-0123456789abcdef0", "demo-image-other"} {
		snaps, err := NewDiskProvider().ListReusable(context.Background(), diskscan.VolumeRef{VolumeID: id})
		require.NoError(t, err)
		assert.Empty(t, snaps, id)
	}
	_, err := NewDiskProvider().Open(context.Background(), diskscan.Snapshot{ID: "snap-x", VolumeID: "vol-x"})
	require.ErrorIs(t, err, diskscan.ErrBlockUnreadable)
}

func TestDiskProvider_NeverDiffsAndReadsPastTheEndAsEOF(t *testing.T) {
	p := NewDiskProvider()
	_, err := p.Changed(context.Background(), diskscan.Snapshot{}, diskscan.Snapshot{})
	require.ErrorIs(t, err, diskscan.ErrNoDiff)

	src := &imageSource{data: []byte("abcd")}
	buf := make([]byte, 8)
	n, err := src.ReadAt(buf, 2)
	assert.Equal(t, 2, n)
	assert.ErrorIs(t, err, io.EOF)
	_, err = src.ReadAt(buf, 4)
	assert.ErrorIs(t, err, io.EOF)
}

// The estate's two instances are the ones with an image, and no other asset
// names one: the root volume refs are what the plan job reads.
func TestEstate_OnlyTheTwoInstancesHaveABundledDisk(t *testing.T) {
	res, err := New().Collect(context.Background(), nil)
	require.NoError(t, err)
	got := map[string]string{}
	for _, a := range res.Assets {
		if v := a.Metadata["root_volume_id"]; v != "" {
			got[a.ID] = v
		}
	}
	assert.Equal(t, map[string]string{
		"i-0acme00000000web1":  DiskVolumeDebian,
		"i-0acme0000000batch1": DiskVolumeEncrypted,
	}, got)
}
