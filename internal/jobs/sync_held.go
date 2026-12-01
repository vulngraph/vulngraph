package jobs

import "github.com/vulngraph/vulngraph/internal/collect"

// syncHeldBytesPerRow estimates the live heap one collected row costs while
// its sync runs. Measured, not derived: 14 concurrent syncs of about 351,560
// findings and 17,578 assets each held about 5.5 GiB between them, which is
// about 1.1 KB per row, rounded up. It is an average over that fixture's rows;
// a connector with unusually large metadata holds more than this says.
const syncHeldBytesPerRow = 1200

// syncHeldBytes is what admission is told a sync holds once its collector has
// returned.
func syncHeldBytes(res collect.Result) int64 {
	return int64(len(res.Assets)+len(res.Edges)+len(res.Findings)) * syncHeldBytesPerRow
}
