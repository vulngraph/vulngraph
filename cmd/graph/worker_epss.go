package main

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/intel/epss"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// epssBootRetryInterval is the wait after a failed boot download of the
// worker's EPSS catalog.
const epssBootRetryInterval = 5 * time.Minute

// workerEPSS returns the EPSS catalog the worker's enrichment reads and, with
// the feed on (a non-nil fetcher), downloads it in this process at boot.
//
// The catalog lives in this process's memory. The periodic refresh_epss job
// keeps it current, but that job is a cluster-wide singleton: its boot run is
// a River insert ten minutes out, deduplicated against any copy still queued,
// running or retrying from the process before, and admitted in the enrich
// capacity class beside every enrich job. None of that is guaranteed to fill
// this process's catalog, and until something does every CVE finding is
// scored with EPSS unmeasured. Until the first download lands the catalog
// reports not loaded, so EPSS reads as unknown, never as a low score.
func workerEPSS(ctx context.Context, fetcher jobs.EPSSFetcher) *epss.Cache {
	cache := epss.NewCache()
	if fetcher != nil {
		safego(ctx, "worker-epss-boot-load", func() { loadEPSS(ctx, fetcher, cache, epssBootRetryInterval) })
	}
	return cache
}

// loadEPSS downloads the catalog until one loads, waiting retry after each
// failure, then returns: the periodic job refreshes it from then on.
func loadEPSS(ctx context.Context, fetcher jobs.EPSSFetcher, cache *epss.Cache, retry time.Duration) {
	for {
		cat, err := fetcher.Fetch(ctx)
		if err == nil {
			cache.Set(cat)
			if cache.Loaded() {
				log.FromContext(ctx).Info().Int("epss_catalog", cat.Len()).Msg("worker: epss catalog loaded at boot")
				return
			}
			log.FromContext(ctx).Warn().Msg("worker: epss download held no scores; EPSS stays unknown until one does")
		} else {
			log.FromContext(ctx).Warn().Err(err).Msg("worker: epss catalog download failed; EPSS stays unknown until it succeeds")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}
