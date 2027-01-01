package enrich

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// seedBatchReader reads many asset rows at once, with Get's answer for each.
// asset.Service implements it.
type seedBatchReader interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// safetyEdgeBatcher reads the safety edges of many resources at once, each
// resource's rows exactly as its own EdgesOut and EdgesIntoTypes return them.
// asset.Service implements it.
type safetyEdgeBatcher interface {
	EdgesOutTypesBatch(ctx context.Context, srcIDs, edgeTypes []string) ([]asset.Edge, error)
	EdgesIntoTypesBatch(ctx context.Context, dstIDs, edgeTypes []string) ([]asset.Edge, error)
}

// pagePreloader is a source that reads for a whole page what its Evaluate
// would read per finding.
type pagePreloader interface {
	preloadPage(ctx context.Context, rows []finding.Finding)
}

// safetyOutTypes are the out-edge types assessSafety reads per resource:
// fixTargetOf's defined_in and mentioned_in, and HasExposureEdge's exposure.
var safetyOutTypes = []string{asset.EdgeTypeDefinedIn, asset.EdgeTypeMentionedIn, asset.EdgeTypeExposedToInternet}

// deployEdgeTypes is fixTargetOf's in-edge read.
var deployEdgeTypes = []string{"deploys_to"}

// preloadPage reads, for every resource of the page at once, what each
// finding's seed read and safety assessment would read for it alone: the
// asset row (one ByIDs), its typed out-edges (one read for all three types)
// and its dependents and deploys_to in-edges (one read each). The answers
// go into the page memo under the keys pageSafety reads, so a page costs four
// reads, not six per resource; a page of one still folds three edge reads
// into one.
//
// A failed read is every one of its ids' answer for this page, the same
// error each per-resource read would have returned: the seed reads unknown
// and the safety signal is left unknown, never a clean zero. Only a page
// whose context ended keeps nothing, so each finding reads for itself.
//
// A source that reads per finding what a page can read at once
// (pagePreloader) preloads its own reads alongside.
func (s *Service) preloadPage(ctx context.Context, rows []finding.Finding) {
	var reads []func()
	for _, src := range s.sources {
		if p, ok := src.(pagePreloader); ok {
			reads = append(reads, func() { p.preloadPage(ctx, rows) })
		}
	}
	var ids []string
	for _, f := range rows {
		if f.ResourceID != "" {
			ids = append(ids, f.ResourceID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if r, ok := s.safety.(seedBatchReader); ok && len(ids) > 0 {
		reads = append(reads, func() { s.preloadSeeds(ctx, r, ids) })
	}
	if b, ok := s.safety.(safetyEdgeBatcher); ok && len(ids) > 0 {
		reads = append(reads,
			func() { s.preloadOutEdges(ctx, b, ids) },
			func() { s.preloadInEdges(ctx, b, ids, dependentEdgeTypes) },
			func() { s.preloadInEdges(ctx, b, ids, deployEdgeTypes) })
	}
	var wg sync.WaitGroup
	for _, read := range reads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(ctx).Error().Any("panic", p).Msg("enrich: page preload panicked; findings read for themselves")
				}
			}()
			read()
		}()
	}
	wg.Wait()
	s.preloadWorkflowRisk(ctx, rows)
}

func (s *Service) preloadSeeds(ctx context.Context, r seedBatchReader, ids []string) {
	rows, err := r.ByIDs(ctx, ids)
	byID := make(map[string]asset.Asset, len(rows))
	for _, a := range rows {
		byID[a.ID] = a
	}
	for _, id := range ids {
		a, found := byID[id]
		switch {
		case err != nil:
			pagePrime(ctx, s.safety, "get", id, asset.Asset{}, fmt.Errorf("seed rows: %w", err))
		case !found:
			pagePrime(ctx, s.safety, "get", id, asset.Asset{}, fmt.Errorf("Get: %w", asset.ErrNotFound))
		default:
			pagePrime(ctx, s.safety, "get", id, a, nil)
		}
	}
}

func (s *Service) preloadOutEdges(ctx context.Context, b safetyEdgeBatcher, ids []string) {
	edges, err := b.EdgesOutTypesBatch(ctx, ids, safetyOutTypes)
	if err != nil {
		err = fmt.Errorf("safety out-edges: %w", err)
	}
	byKey := map[string][]asset.Edge{}
	for _, e := range edges {
		k := e.SrcID + "\x00" + e.EdgeType
		byKey[k] = append(byKey[k], e)
	}
	for _, id := range ids {
		for _, typ := range safetyOutTypes {
			pagePrime(ctx, s.safety, "edges_out", id+"\x00"+typ, byKey[id+"\x00"+typ], err)
		}
		pagePrime(ctx, s.safety, "has_exposure_edge", id, asset.AnyExposureEdge(byKey[id+"\x00"+asset.EdgeTypeExposedToInternet]), err)
	}
}

func (s *Service) preloadInEdges(ctx context.Context, b safetyEdgeBatcher, ids, edgeTypes []string) {
	edges, err := b.EdgesIntoTypesBatch(ctx, ids, edgeTypes)
	if err != nil {
		err = fmt.Errorf("safety in-edges: %w", err)
	}
	byDst := map[string][]asset.Edge{}
	for _, e := range edges {
		byDst[e.DstID] = append(byDst[e.DstID], e)
	}
	for _, id := range ids {
		pagePrime(ctx, s.safety, "edges_into_types", pageIDs(id, edgeTypes), byDst[id], err)
	}
}
