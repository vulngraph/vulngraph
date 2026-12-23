package main

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/intel/epss"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// epssRefreshInterval is how often serve re-downloads the EPSS catalog;
// epssRetryInterval is the wait after a failed download. FIRST.org publishes daily.
const (
	epssRefreshInterval = 24 * time.Hour
	epssRetryInterval   = time.Hour
)

// serveEPSS returns the EPSS scorer for the finding-detail read, or nil when the
// feed is off. The worker's catalog lives in the worker's memory, so serve keeps
// its own, filled from the same feed; until the first download lands the scorer
// reports not loaded and EPSS reads as unknown.
func serveEPSS(ctx context.Context, feeds jobs.Feeds) respond.EPSSScorer {
	if !feeds.EPSS {
		return nil
	}
	cache := epss.NewCache()
	safego(ctx, "serve-epss-refresh", func() { refreshEPSS(ctx, epss.NewFetcher(), cache) })
	return cache
}

func refreshEPSS(ctx context.Context, fetcher jobs.EPSSFetcher, cache jobs.EPSSCache) {
	for {
		wait := epssRefreshInterval
		cat, err := fetcher.Fetch(ctx)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("serve: epss catalog download failed; EPSS stays unknown until it succeeds")
			wait = epssRetryInterval
		} else {
			cache.Set(cat)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// newFindingReadService builds the read-only respond service behind the
// finding-detail view and MCP. A nil scorer leaves EPSS unknown.
func newFindingReadService(blast respond.BlastRadiusProvider, peers respond.Peers, assets findingReadAssets,
	factors respond.FactorsReader, scorer respond.EPSSScorer, ownerKeys []string) *respond.Service {
	svc := respond.NewReadService(blast, peers, assets).
		WithOwnerTagKeys(ownerKeys). // same owner keys enrich routes by
		WithFactors(factors).        // score breakdown in finding-detail view
		WithRepositoryLineage(assets).
		WithWorkloadInventory(assets) // deploy state of a package: absent only when every runtime is inventoried
	if scorer != nil {
		svc.WithEPSS(scorer) // live EPSS probability for CVE findings
	}
	return svc
}

// findingReadAssets is what the finding-detail read needs of the asset service.
type findingReadAssets interface {
	respond.Lineage
	respond.RepositoryLineage
	respond.InventoryReader
}
