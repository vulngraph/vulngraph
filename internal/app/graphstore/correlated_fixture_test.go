package graphstore

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fixtureSweepView is the inventory view of the exposure sweep the test edge
// sources stand behind (asset.EdgeSyncResult.ExposureView).
var fixtureSweepView = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

// fixtureFirstSeen is long before fixtureSweepView: the first-seen time of a
// fixture asset that does not carry its own.
var fixtureFirstSeen = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// correlatedFixture returns a copy of assets in which every asset without a
// first-seen time was first seen at fixtureFirstSeen, so the fixture sweep
// evaluated it. An asset that carries its own keeps it.
func correlatedFixture(assets []asset.Asset) []asset.Asset {
	if assets == nil {
		return nil
	}
	out := make([]asset.Asset, len(assets))
	for i, a := range assets {
		if asset.FirstSeen(a).IsZero() {
			a.FirstDiscoveredAt = fixtureFirstSeen
		}
		out[i] = a
	}
	return out
}
