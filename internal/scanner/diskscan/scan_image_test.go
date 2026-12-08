package diskscan

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/diskscan/disktest"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// debian12DiskFixture is the disk built by internal/collect/demo/disk/build-debian12-disk.sh: an
// MBR table and one ext4 filesystem written by the real mke2fs.
const debian12DiskFixture = "../../collect/demo/disk/debian12-disk.img.gz"

// debian12DiskPackages is what that script puts in the dpkg status database.
var debian12DiskPackages = []pkginventory.InstalledPackage{
	{Ecosystem: "Debian:12", Name: "base-files", Version: "12.4+deb12u5", Source: "var/lib/dpkg/status", SourceName: "base-files"},
	{Ecosystem: "Debian:12", Name: "bash", Version: "5.2.15-2+b2", Source: "var/lib/dpkg/status", SourceName: "bash", SourceVersion: "5.2.15-2"},
	{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1~deb12u2", Source: "var/lib/dpkg/status", SourceName: "openssl"},
	{Ecosystem: "Debian:12", Name: "zlib1g", Version: "1:1.2.13.dfsg-1", Source: "var/lib/dpkg/status", SourceName: "zlib"},
}

func debian12Disk(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(debian12DiskFixture)
	require.NoError(t, err)
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	img, err := io.ReadAll(zr)
	require.NoError(t, err)
	return img
}

// The bytes below the scanner are a filesystem a real mkfs wrote, not one the
// repo's own image builder laid out.
func TestScanDisk_RealMke2fsImage(t *testing.T) {
	res := scan(t, debian12Disk(t), Limits{})
	require.True(t, res.InventoryKnown, "gap %q", res.Gap)
	assert.Empty(t, res.Gap)
	assert.Equal(t, "Debian:12", res.Ecosystem)
	assert.ElementsMatch(t, debian12DiskPackages, res.Packages)
}

// A disk the scanner cannot read ends as a gap with no packages, never as an
// inventory that happens to be empty.
func TestScanDisk_UnreadableDisksAreGapsNotCleanInventories(t *testing.T) {
	luks := append([]byte("LUKS\xba\xbe\x00\x01"), make([]byte, 4096)...)
	tests := []struct {
		name string
		img  []byte
		gap  string
	}{
		{"LUKS volume", disktest.MBRDisk(disktest.Part{Data: luks, MBRType: 0x83}), GapEncryptedNoKey},
		{"filesystem that is neither ext nor XFS", disktest.MBRDisk(disktest.Part{Data: append([]byte("NTFS    "), make([]byte, 1<<20)...), MBRType: 0x83}), GapUnsupportedFS},
		{"LVM physical volume", disktest.GPTDisk(disktest.Part{Data: make([]byte, 4096), GPTType: disktest.GUIDLVM}), GapUnsupportedPartition},
		{"ext4 root with no package database", disktest.MBRDisk(disktest.Part{Data: rootWithOnlyOSRelease(), MBRType: 0x83}), GapReadError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireUnknown(t, scan(t, tc.img, Limits{}), tc.gap)
		})
	}
}

func rootWithOnlyOSRelease() []byte {
	e := disktest.NewExt4(bigExt4())
	e.WriteFile("etc/os-release", []byte(debianRelease))
	return e.Bytes()
}
