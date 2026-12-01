package jobs

import "github.com/vulngraph/vulngraph/internal/collect"

// syncHeldBytesPerRow estimates the live heap one collected row costs while
// its sync runs. Measured, not derived: 14 concurrent syncs of about 351,560
// findings and 17,578 assets each held about 5.5 GiB between them, which is
// about 1.1 KB per row, rounded up. It is an average over that fixture's rows;
// a connector with unusually large metadata holds more than this says.
const syncHeldBytesPerRow = 1200

// syncHeldBytesPerRecordedFinding estimates what a sync keeps of a finding once
// its payload is released: its ID in the emitted set and, when it is new or
// changed, a reference to offer for enrichment. Derived from those shapes, not
// measured.
const syncHeldBytesPerRecordedFinding = 200

// syncHeldBytes is what admission is told a sync holds once its collector has
// returned.
//
// A streamed collection never held its findings together, and they are not in
// res. Its peak is the assets and edges, the largest batch the collector handed
// over, and what is kept of each finding already recorded. Counting every
// streamed finding as a held row would have admission keep room for memory the
// sync does not use.
func syncHeldBytes(res collect.Result, streamed streamedFindings) int64 {
	rows := len(res.Assets) + len(res.Edges) + len(res.Findings) + streamed.largestBatch
	return int64(rows)*syncHeldBytesPerRow + int64(streamed.recorded)*syncHeldBytesPerRecordedFinding
}
