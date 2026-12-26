package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// exposureFallback is the ClickHouse read behind the fingerprint's exposure
// for a resource the graph cannot place. asset.Service implements it.
type exposureFallback interface {
	IsExposedEdge(ctx context.Context, assetID string) (bool, error)
	// ConfirmedExposureIDs returns the ids, of at most 1000, that carry a
	// confirmed exposed_to_internet edge.
	ConfirmedExposureIDs(ctx context.Context, ids []string) ([]string, error)
}

// exposureReadMaxIDs is ConfirmedExposureIDs' bound per call.
const exposureReadMaxIDs = 1000

type exposurePageKey struct{}

// exposurePage is one enrich page's ClickHouse exposure answers, read in one
// call for every page resource the graph could not place. A resource the
// page read is in read; an exposed one is also in exposed. A failed read keeps
// err, so every resource it covered answers as unknown, never as not exposed.
type exposurePage struct {
	read    map[string]bool
	exposed map[string]bool
	err     error
}

// preloadExposurePage reads the confirmed exposure of resourceIDs and returns
// ctx carrying it. Before this, each finding on a package read the package's
// exposed_to_internet edges alone.
func preloadExposurePage(ctx context.Context, assets exposureFallback, resourceIDs []string) context.Context {
	if len(resourceIDs) == 0 {
		return ctx
	}
	page := &exposurePage{read: make(map[string]bool, len(resourceIDs)), exposed: map[string]bool{}}
	for _, id := range resourceIDs {
		page.read[id] = true
	}
	for start := 0; start < len(resourceIDs) && page.err == nil; start += exposureReadMaxIDs {
		ids, err := assets.ConfirmedExposureIDs(ctx, resourceIDs[start:min(start+exposureReadMaxIDs, len(resourceIDs))])
		if err != nil {
			page.err = err
			break
		}
		for _, id := range ids {
			page.exposed[id] = true
		}
	}
	if page.err != nil {
		log.FromContext(ctx).Warn().Err(page.err).Int("resources", len(resourceIDs)).
			Msg("enrich: exposure page read failed; the page's exposure stays unmeasured")
	}
	return context.WithValue(ctx, exposurePageKey{}, page)
}

// exposedCH answers resourceID's exposure from the page when it read the
// resource, and reads it alone otherwise. A failed read is an error, which
// the fingerprint carries forward as unmeasured.
func exposedCH(ctx context.Context, assets exposureFallback, resourceID string) (bool, error) {
	if page, ok := ctx.Value(exposurePageKey{}).(*exposurePage); ok && page.read[resourceID] {
		if page.err != nil {
			return false, fmt.Errorf("exposure page read: %w", page.err)
		}
		return page.exposed[resourceID], nil
	}
	return assets.IsExposedEdge(ctx, resourceID)
}
