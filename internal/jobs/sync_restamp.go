package jobs

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// restampLastSeen returns assets with LastSeen set to this sweep's clock, so
// "we saw it" is recorded for every collected asset rather than only the ones
// whose content changed.
//
// Liveness is last_seen, not row presence. The per-asset content diff writes
// ONLY changed assets, and asset.ContentHash deliberately excludes LastSeen —
// so without this, a stable, unchanging resource would never have its
// last_seen refreshed, and the column would quietly come to mean "last
// CHANGED" instead of "last observed". Every liveness gate, staleness report,
// and TTL that reads last_seen as "still exists" depends on it being
// refreshed regardless of whether the asset's content moved — stable,
// long-lived infrastructure is exactly what such a gap would misread as gone.
// Refreshed means within asset.RestampWriteInterval of every sweep, not on
// every sweep: an identical set written more recently than that is not
// written again.
//
// The diff itself is untouched and still gates the expensive half — which
// assets get re-checked and re-enriched (changedAssetIDs). This only
// decouples "what we re-observe" from "what we re-evaluate"; the extra write
// is a ReplacingMergeTree insert that dedups on merge, the same trade already
// accepted for edges.
func restampLastSeen(assets []asset.Asset, now time.Time) []asset.Asset {
	out := make([]asset.Asset, len(assets))
	copy(out, assets)
	for i := range out {
		out[i].LastSeen = now
	}
	return out
}
