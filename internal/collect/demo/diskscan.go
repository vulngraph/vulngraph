package demo

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"fmt"
	"io"
	"time"

	engine "github.com/vulngraph/vulngraph/internal/scanner/diskscan"
)

// Disk scanning on the demo estate reads a bundled disk image with the same
// scanner and jobs a cloud snapshot goes through; only the block source is
// local. Two instances have a "snapshot": the web server's readable Debian
// disk and the batch worker's encrypted one. Any other volume has none.
const (
	// DiskVolumeDebian and DiskVolumeEncrypted are the root volume refs of the
	// two demo instances that have a disk image.
	DiskVolumeDebian    = "demo-image-debian12"
	DiskVolumeEncrypted = "demo-image-encrypted"

	// DiskProviderName is the provider the demo's snapshots carry.
	DiskProviderName = "demo"

	maxDiskImageBytes = 16 << 20
)

// debian12DiskGz is an 8 MiB MBR disk with one ext4 filesystem written by a
// real mke2fs, holding a Debian 12 dpkg database. disk/build-debian12-disk.sh
// regenerates it.
//
//go:embed disk/debian12-disk.img.gz
var debian12DiskGz []byte

// luksMarker is the first sector of a LUKS volume: the scanner reads it as an
// encrypted disk it cannot open, and reports the encrypted_no_key gap.
var luksMarker = append([]byte("LUKS\xba\xbe\x00\x01"), make([]byte, 4088)...)

// DiskProvider is the engine.Provider of the demo connector. It holds no
// client and makes no call: every snapshot it lists is one of the bundled
// images.
type DiskProvider struct{ now func() time.Time }

var _ engine.Provider = (*DiskProvider)(nil)

func NewDiskProvider() *DiskProvider { return &DiskProvider{now: time.Now} }

// ListReusable returns the bundled snapshot of vol, or none for a volume that
// has no image.
func (p *DiskProvider) ListReusable(_ context.Context, vol engine.VolumeRef) ([]engine.Snapshot, error) {
	switch vol.VolumeID {
	case DiskVolumeDebian, DiskVolumeEncrypted:
		return []engine.Snapshot{{
			ID: "bundled-" + vol.VolumeID, Provider: DiskProviderName, Region: vol.Region, VolumeID: vol.VolumeID,
			Encrypted: vol.VolumeID == DiskVolumeEncrypted, CreatedAt: p.now().UTC(),
		}}, nil
	}
	return nil, nil
}

// Open returns the bytes of a snapshot ListReusable returned.
func (p *DiskProvider) Open(_ context.Context, snap engine.Snapshot) (engine.BlockSource, error) {
	switch snap.VolumeID {
	case DiskVolumeDebian:
		zr, err := gzip.NewReader(bytes.NewReader(debian12DiskGz))
		if err != nil {
			return nil, fmt.Errorf("Open: %w", err)
		}
		img, err := io.ReadAll(io.LimitReader(zr, maxDiskImageBytes))
		if err != nil {
			return nil, fmt.Errorf("Open: %w", err)
		}
		return &imageSource{data: img}, nil
	case DiskVolumeEncrypted:
		return &imageSource{data: luksMarker}, nil
	}
	return nil, fmt.Errorf("Open: %s: %w", snap.ID, engine.ErrBlockUnreadable)
}

// Changed never diffs: a demo disk is read in full.
func (p *DiskProvider) Changed(context.Context, engine.Snapshot, engine.Snapshot) ([]engine.Extent, error) {
	return nil, engine.ErrNoDiff
}

type imageSource struct{ data []byte }

func (s *imageSource) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (s *imageSource) Size() int64  { return int64(len(s.data)) }
func (s *imageSource) Close() error { return nil }
