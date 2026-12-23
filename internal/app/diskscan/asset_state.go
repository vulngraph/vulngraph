package diskscan

import (
	"context"
	"errors"
	"fmt"
)

// Gaps of a VM's own state, beside the volume gaps.
const (
	// GapNotRecorded: the VM's connector has disk scanning on, but no sync has
	// stamped a disk scan state on the VM yet.
	GapNotRecorded = "not_recorded"
	// GapConnectorRemoved: the connector the VM names no longer exists, so
	// nothing scans it.
	GapConnectorRemoved = "connector_removed"
	// GapNoConnector: the VM names no connector, so whether disk scanning is
	// on for it is unknown.
	GapNoConnector = "no_connector"
)

// gapReasons are the fixed sentences for a VM whose disk was not read. Each
// says the disk was not read: none of them is a clean result.
var gapReasons = map[string]string{
	GapNotEnabled:           "disk scanning is off for this VM's connector, so its disk was not read; an admin turns it on in the UI",
	GapNotRecorded:          "disk scanning is on for this VM's connector, but no sync has recorded a disk scan result for it yet",
	GapNoConnector:          "the VM names no connector, so whether disk scanning covers it is unknown",
	GapConnectorRemoved:     "the connector that collected this VM no longer exists, so its disk is not read",
	GapNoSnapshotAvailable:  "no snapshot of this volume exists to read",
	GapSnapshotPending:      "a snapshot was requested but was not ready yet; the next run tries again",
	GapEncryptedNoKey:       "the volume is encrypted and no key is available to read it",
	GapUnsupportedFS:        "the filesystem is not one the disk scan can read",
	GapUnsupportedPartition: "the disk layout is not supported",
	GapReadError:            "the disk could not be read completely",
	GapOverCap:              "the volume is larger than the scan limits allow",
	GapPermissionDenied:     "the cloud role may not read or create snapshots of this volume",
	GapStale:                "the last successful read is too old to trust",
}

// GapReason is the sentence for a VM state's gap; a gap with no sentence of
// its own still says the disk was not read.
func GapReason(state, gap string) string {
	if state == AssetScanned {
		return ""
	}
	if r, ok := gapReasons[gap]; ok {
		return r
	}
	if gap != "" {
		return "the disk was not read (" + gap + ")"
	}
	return "no disk scan has produced a package list for this VM"
}

// resolveAssetState reads a VM's state from its stamp and whether its
// connector has disk scanning on now. The connector's current mode wins:
// turning disk scanning off hides what it found even before the next sync
// re-stamps the VM, and an unstamped VM of a connector with it off is
// not_enabled, never a bare none. connectorID is empty when the VM names none.
func resolveAssetState(stamp, gap, connectorID string, on, removed bool) (string, string) {
	switch {
	case connectorID == "" && stamp == "":
		return AssetNone, GapNoConnector
	case connectorID == "":
		return stamp, gap
	case removed:
		return AssetNotEnabled, GapConnectorRemoved
	case !on:
		return AssetNotEnabled, GapNotEnabled
	case stamp == "":
		return AssetNone, GapNotRecorded
	}
	return stamp, gap
}

// AssetState is a VM's disk scan state: its stamp, read against whether its
// connector has disk scanning on now. A failed opt-in read is an error, never
// a state.
func (s *Service) AssetState(ctx context.Context, connectorID, stamp, gap string) (state, stateGap string, err error) {
	on, removed := false, false
	if connectorID != "" {
		set, err := s.conns.DiskScanSettings(ctx, connectorID)
		switch {
		case errors.Is(err, ErrNotFound):
			removed = true
		case err != nil:
			return "", "", fmt.Errorf("AssetState: %w", err)
		default:
			on, removed = set.Mode.Enabled(), set.Missing
		}
	}
	state, stateGap = resolveAssetState(stamp, gap, connectorID, on, removed)
	return state, stateGap, nil
}
