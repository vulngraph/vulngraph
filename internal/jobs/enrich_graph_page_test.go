package jobs

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type graphPageKey struct{}

// pagedGraph is a GraphContextProvider that batches a page, and records
// whether each read carried the page.
type pagedGraph struct {
	mu       sync.Mutex
	preloads [][]string
	unpaged  int
}

func (g *pagedGraph) PreloadGraphPage(ctx context.Context, ids []string) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.preloads = append(g.preloads, ids)
	return context.WithValue(ctx, graphPageKey{}, true)
}

func (g *pagedGraph) read(ctx context.Context) {
	if ctx.Value(graphPageKey{}) == nil {
		g.mu.Lock()
		g.unpaged++
		g.mu.Unlock()
	}
}

func (g *pagedGraph) IsExposedEdge(ctx context.Context, _ string) (bool, error) {
	g.read(ctx)
	return false, nil
}

func (g *pagedGraph) PrivescBucket(ctx context.Context, _ string) (string, error) {
	g.read(ctx)
	return "0", nil
}

// pageScorer records whether scoring ran on the page's context.
type pageScorer struct {
	batchWorkScorer
	paged bool
}

func (s *pageScorer) EnrichBatch(ctx context.Context, rows []finding.Finding) ([]enrich.Score, error) {
	s.paged = ctx.Value(graphPageKey{}) != nil
	return s.batchWorkScorer.EnrichBatch(ctx, rows)
}

// A page's graph context is read once, for its distinct resources, before
// any finding is fingerprinted, and every read and the scoring that follow
// carry it.
func TestProcessEnrichment_PreloadsTheGraphPageOnce(t *testing.T) {
	rows := []finding.Finding{
		{ID: "f1", Source: "s", Severity: finding.SeverityHigh, ResourceID: "r1"},
		{ID: "f2", Source: "s", Severity: finding.SeverityHigh, ResourceID: "r1"},
		{ID: "f3", Source: "s", Severity: finding.SeverityHigh, ResourceID: "r2"},
		{ID: "f4", Source: "s", Severity: finding.SeverityHigh},
	}
	reader := &batchWorkReader{fakeFetcher: newFakeFetcher(rows...)}
	graph, scorer := &pagedGraph{}, &pageScorer{}
	w := &EnrichWorker{findings: reader, enrich: scorer, graph: graph, now: func() time.Time { return gateNow }}
	inputs := make([]enrichwork.Input, len(rows))
	for i, f := range rows {
		inputs[i] = enrichwork.Input{ID: f.ID, Source: f.Source}
	}
	require.NoError(t, (&batchEnrichmentProcessor{worker: w, findings: reader}).processAll(t, t.Context(), inputs))
	require.Equal(t, [][]string{{"r1", "r2"}}, graph.preloads)
	require.Zero(t, graph.unpaged, "every graph read carries the page")
	require.True(t, scorer.paged, "scoring reads the page")
}

// privescPagedGraph answers PrivescBucket and IsExposedEdge from a page its
// preloads read once. It records the resources each preload read, and counts
// every read whose resource was not in the page its context carries: a read
// alone, or one answered from another slice's page.
type privescPagedGraph struct {
	mu       sync.Mutex
	preloads [][]string // privesc pages, one per preload, in order
	exposure [][]string // exposure pages, one per preload, in order
	alone    int
}

type privescPageKey struct{}
type exposurePageKey struct{}

func pageSet(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

func (g *privescPagedGraph) PreloadPrivescPage(ctx context.Context, ids []string) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.preloads = append(g.preloads, slices.Clone(ids))
	return context.WithValue(ctx, privescPageKey{}, pageSet(ids))
}

func (g *privescPagedGraph) PreloadExposurePage(ctx context.Context, ids []string) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.exposure = append(g.exposure, slices.Clone(ids))
	return context.WithValue(ctx, exposurePageKey{}, pageSet(ids))
}

func (g *privescPagedGraph) answer(ctx context.Context, key any, id string) {
	if set, _ := ctx.Value(key).(map[string]bool); !set[id] {
		g.mu.Lock()
		g.alone++
		g.mu.Unlock()
	}
}

func (g *privescPagedGraph) PrivescBucket(ctx context.Context, id string) (string, error) {
	g.answer(ctx, privescPageKey{}, id)
	return "0", nil
}

func (g *privescPagedGraph) IsExposedEdge(ctx context.Context, id string) (bool, error) {
	g.answer(ctx, exposurePageKey{}, id)
	return false, nil
}

// countingReader counts the finding reads a page makes.
type countingReader struct {
	batchWorkReader
	mu       sync.Mutex
	reads    int
	rechecks int
}

func (r *countingReader) ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	return r.batchWorkReader.ByIDs(ctx, ids)
}

func (r *countingReader) BySourceIDs(ctx context.Context, source string, ids []string) ([]finding.Finding, error) {
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	return r.batchWorkReader.BySourceIDs(ctx, source, ids)
}

func (r *countingReader) ResolutionStates(ctx context.Context, ids []string) (map[string]bool, error) {
	r.mu.Lock()
	r.reads++
	r.rechecks++
	r.mu.Unlock()
	return r.batchWorkReader.ResolutionStates(ctx, ids)
}

// However many findings a page holds on one package, it makes a bounded
// number of finding reads (the hydrate, and the resolution recheck of the
// alertable ones, which reads their resolution, not their rows) and one
// privesc read; no finding reads its resource alone.
func TestProcessEnrichment_FindingReadsAreBoundedPerPage(t *testing.T) {
	for _, n := range []int{1, 10, enrich.MaxBatchFindings} {
		rows := make([]finding.Finding, n)
		inputs := make([]enrichwork.Input, n)
		for i := range rows {
			sev := finding.SeverityHigh
			if i%2 == 0 {
				sev = finding.SeverityCritical // alertable: rechecked after scoring
			}
			rows[i] = finding.Finding{ID: fmt.Sprintf("f%03d", i), Source: "osv", Severity: sev, ResourceID: "pkg:deb/example/lib@1.0"}
			inputs[i] = enrichwork.Input{ID: rows[i].ID, Source: rows[i].Source}
		}
		reader := &countingReader{batchWorkReader: batchWorkReader{fakeFetcher: newFakeFetcher(rows...)}}
		graph := &privescPagedGraph{}
		w := &EnrichWorker{findings: reader, enrich: &batchWorkScorer{}, graph: graph, now: func() time.Time { return gateNow }}
		require.NoError(t, (&batchEnrichmentProcessor{worker: w, findings: reader}).processAll(t, t.Context(), inputs))
		require.Equal(t, 2, reader.reads, "page of %d: one hydrate and one recheck", n)
		require.Equal(t, 1, reader.rechecks, "page of %d: the recheck is the narrow resolution read", n)
		require.Equal(t, [][]string{{"pkg:deb/example/lib@1.0"}}, graph.preloads, "page of %d: one privesc read", n)
		require.Equal(t, [][]string{{"pkg:deb/example/lib@1.0"}}, graph.exposure, "page of %d: one exposure read", n)
		require.Zero(t, graph.alone, "page of %d: no finding reads its resource alone", n)
	}
}

// The in-process engine does not batch: no page is read.
func TestProcessEnrichment_NoPreloadWithoutABatchingGraph(t *testing.T) {
	w := &EnrichWorker{graph: &stubGraphOnly{}}
	ctx := t.Context()
	require.Equal(t, ctx, w.preloadGraphPage(ctx, []finding.Finding{{ResourceID: "r1"}}))
}

type stubGraphOnly struct{}

func (stubGraphOnly) IsExposedEdge(context.Context, string) (bool, error) { return false, nil }
func (stubGraphOnly) PrivescBucket(context.Context, string) (string, error) {
	return "0", nil
}
