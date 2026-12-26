package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// privescCounter is the narrow ClickHouse read behind the fingerprint's
// privesc bucket. finding.Service implements it.
type privescCounter interface {
	OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error)
}

type privescPageKey struct{}

// privescPage is one enrich page's ClickHouse privesc counts, read in one
// call for every page resource the graph could not answer. A resource the
// page read is in read; one with no open privesc findings is absent from
// counts. A failed read keeps err, so every resource it covered answers as
// unmeasured, never as zero.
type privescPage struct {
	read   map[string]bool
	counts map[string]int
	err    error
}

// preloadPrivescPage reads the counts of resourceIDs in one call and returns
// ctx carrying them. Before this, the fingerprint read every finding's whole
// resource (each of a package's thousands of CVE findings re-read all of
// them) just to count its privesc findings.
func preloadPrivescPage(ctx context.Context, counter privescCounter, resourceIDs []string) context.Context {
	if len(resourceIDs) == 0 {
		return ctx
	}
	page := &privescPage{read: make(map[string]bool, len(resourceIDs))}
	for _, id := range resourceIDs {
		page.read[id] = true
	}
	page.counts, page.err = counter.OpenPrivescCounts(ctx, resourceIDs)
	if page.err != nil {
		log.FromContext(ctx).Warn().Err(page.err).Int("resources", len(resourceIDs)).
			Msg("enrich: privesc page read failed; the page's privesc buckets stay unmeasured")
	}
	return context.WithValue(ctx, privescPageKey{}, page)
}

// privescBucketCH answers resourceID's bucket from the page when it read the
// resource, and reads it alone otherwise. A failed read is an error, which the
// fingerprint carries forward as unmeasured.
func privescBucketCH(ctx context.Context, counter privescCounter, resourceID string) (string, error) {
	if page, ok := ctx.Value(privescPageKey{}).(*privescPage); ok && page.read[resourceID] {
		if page.err != nil {
			return "", fmt.Errorf("privesc page read: %w", page.err)
		}
		return enrichcache.PrivescBucketFor(page.counts[resourceID]), nil
	}
	counts, err := counter.OpenPrivescCounts(ctx, []string{resourceID})
	if err != nil {
		return "", err
	}
	return enrichcache.PrivescBucketFor(counts[resourceID]), nil
}
