package jobs

import (
	"context"
	"testing"

	"github.com/vulngraph/vulngraph/internal/app/diskscan"
	"github.com/vulngraph/vulngraph/internal/scanner/diskscan/disktest"
)

// stampingDiskSvc is the in-memory disk-scan service with its read side wired
// to what the worker wrote: Latest returns the newest recorded result.
type stampingDiskSvc struct{ *fakeDiskSvc }

func (s stampingDiskSvc) RecordResult(ctx context.Context, runID string, t diskscan.DiskScanTarget, res diskscan.VolumeResult) error {
	if err := s.fakeDiskSvc.RecordResult(ctx, runID, t, res); err != nil {
		return err
	}
	s.latest[t.AssetID] = s.recorded[len(s.recorded)-1]
	return nil
}

const e2eConnector = "c-e2e"

func newImageE2ESvc() stampingDiskSvc {
	svc := newFakeDiskSvc(diskscan.DiskScanModeExistingSnapshots)
	svc.enabled = []diskscan.ConnectorSettings{{ConnectorID: e2eConnector, Type: "aws", Mode: diskscan.DiskScanModeExistingSnapshots}}
	return stampingDiskSvc{svc}
}

func TestDiskScanImageEndToEnd_ReadableDiskBecomesFleetFinding(t *testing.T) {
	out := runDiskImagePipeline(t, newImageE2ESvc(), e2eConnector, "run-e2e", debian12DiskImage(t))
	requireScannedDebianDisk(t, out)
}

func TestDiskScanImageEndToEnd_UnreadableDiskIsAGapNeverClean(t *testing.T) {
	luks := append([]byte("LUKS\xba\xbe\x00\x01"), make([]byte, 4096)...)
	tests := []struct {
		name string
		img  []byte
		gap  string
	}{
		{"encrypted volume", disktest.MBRDisk(disktest.Part{Data: luks, MBRType: 0x83}), diskscan.GapEncryptedNoKey},
		{"unsupported filesystem", disktest.MBRDisk(disktest.Part{Data: append([]byte("NTFS    "), make([]byte, 1<<20)...), MBRType: 0x83}), diskscan.GapUnsupportedFS},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireUnreadDisk(t, runDiskImagePipeline(t, newImageE2ESvc(), e2eConnector, "run-e2e", tc.img), tc.gap)
		})
	}
}
