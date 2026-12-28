package mcp

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// errNoClusterCoverage: this server has no Kubernetes coverage reader.
var errNoClusterCoverage = errors.New("mcp: no cluster coverage reader")

// prunedCoverage is explore.PrunedCoverage, the caveat the Explore page's
// Cypher answer carries too, naming the tools that count the inventory.
func (h *Handler) prunedCoverage(ctx context.Context, cypher GraphCypher, types explore.TypeFilter) []string {
	var inv explore.InventoryCounter
	if h.assetSummary != nil {
		inv = coverageInventory{summary: h.assetSummary, clusters: h.clusterCoverage}
	}
	var runner explore.CypherRunner
	if cypher != nil {
		runner = cypher
	}
	return explore.PrunedCoverage(ctx, inv, runner, types, func(t string) string {
		return "get_asset_summary or list_assets type=" + t
	})
}

// coverageInventory is the inventory the coverage caveat compares with: the
// counts get_asset_summary serves and the cluster coverage list_connectors
// serves.
type coverageInventory struct {
	summary  AssetSummarizer
	clusters ClusterCoverageReader
}

func (c coverageInventory) Summary(ctx context.Context) (asset.Summary, error) {
	return c.summary.Summary(ctx)
}

func (c coverageInventory) ClusterCoverage(ctx context.Context) (asset.ClusterCoverageReport, error) {
	if c.clusters == nil {
		return asset.ClusterCoverageReport{}, errNoClusterCoverage
	}
	r, err := c.clusters.ClusterCoverage(ctx)
	if err != nil {
		return asset.ClusterCoverageReport{}, fmt.Errorf("ClusterCoverage: %w", err)
	}
	return r, nil
}
