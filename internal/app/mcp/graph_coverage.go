package mcp

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// prunedCoverage is explore.PrunedCoverage, the caveat the Explore page's
// Cypher answer carries too, naming the tools that count the inventory.
func (h *Handler) prunedCoverage(ctx context.Context, cypher GraphCypher, types explore.TypeFilter) []string {
	var inv explore.InventoryCounter
	if h.assetSummary != nil {
		inv = h.assetSummary
	}
	var runner explore.CypherRunner
	if cypher != nil {
		runner = cypher
	}
	return explore.PrunedCoverage(ctx, inv, runner, types, func(t string) string {
		return "get_asset_summary or list_assets type=" + t
	})
}
