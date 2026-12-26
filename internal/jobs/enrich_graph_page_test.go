package jobs

import (
	"context"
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
