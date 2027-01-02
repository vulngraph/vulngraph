package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type sweepCheckReader struct {
	rows    map[string]finding.Finding
	ids     []string
	calls   []int
	keys    []string
	reasons []string
	err     error
	after   func()
	extra   bool
}

func (r *sweepCheckReader) EnrichmentCheckPage(_ context.Context, scope finding.SweepRange, _ string, limit int, _ time.Time, keys, reasons []string) (finding.SweepKeyPage, []finding.EnrichmentCheck, error) {
	r.calls = append(r.calls, limit)
	r.keys, r.reasons = keys, reasons
	if r.err != nil {
		return finding.SweepKeyPage{}, nil, r.err
	}
	page := finding.SweepKeyPage{IDs: append([]string(nil), r.ids...), Done: true}
	if len(r.ids) > 0 {
		page.AfterID = r.ids[len(r.ids)-1]
	}
	var out []finding.EnrichmentCheck
	for _, id := range r.ids {
		f, ok := r.rows[id]
		if !ok || f.Source != scope.Source {
			continue
		}
		row := finding.EnrichmentCheck{ID: f.ID, Source: f.Source, Type: f.Type, Severity: f.Severity, ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt, Score: f.Score, KnownExploited: f.KnownExploited, Metadata: maps.Clone(f.Metadata)}
		if slices.ContainsFunc(reasons, func(p string) bool { return strings.HasPrefix(f.MustFixReason, p) }) {
			row.MustFixReason = f.MustFixReason
		}
		out = append(out, row)
	}
	if r.extra {
		out = append(out, finding.EnrichmentCheck{ID: "unrequested", Source: scope.Source})
	}
	if r.after != nil {
		r.after()
	}
	return page, out, nil
}

func checkTestIDs(c *enrichmentSweepChecker, ctx context.Context, source string, ids []string) ([]string, error) {
	reader := c.findings.(*sweepCheckReader)
	reader.ids = ids
	page, needed, err := c.Page(ctx, finding.SweepRange{Source: source}, "", max(1, len(ids)), gateNow)
	if err != nil && len(page.IDs) != 0 {
		return nil, fmt.Errorf("failed check returned publishable cursor")
	}
	return needed, err
}

func TestSweepCheckUsesExistingFreshnessInputs(t *testing.T) {
	base := finding.Finding{ID: "id", Source: "base_image", Type: "vulnerability", CheckID: "cve",
		ResourceID: "resource", Severity: finding.SeverityHigh, Score: 30, Metadata: map[string]string{
			finding.SecretValidityKey: "active", "base_layer_kev": "1", "base_layer_cves": "2",
			"running_images": "3", "exposed_workloads": "4"}}
	tests := []struct {
		name string
		edit func(*finding.Finding, *enrichcache.Entry)
		want bool
	}{
		{"fresh", func(*finding.Finding, *enrichcache.Entry) {}, false},
		{"zero score", func(f *finding.Finding, _ *enrichcache.Entry) { f.Score = 0 }, true},
		{"severity", func(f *finding.Finding, _ *enrichcache.Entry) { f.Severity = finding.SeverityCritical }, true},
		{"type", func(f *finding.Finding, _ *enrichcache.Entry) { f.Type = "other" }, true},
		{"resource", func(f *finding.Finding, _ *enrichcache.Entry) { f.ResourceID = "other" }, true},
		{"check", func(f *finding.Finding, _ *enrichcache.Entry) { f.CheckID = "other" }, true},
		{"kev", func(f *finding.Finding, _ *enrichcache.Entry) { f.KnownExploited = true }, true},
		{"secret", func(f *finding.Finding, _ *enrichcache.Entry) { f.Metadata[finding.SecretValidityKey] = "revoked" }, true},
		{"root cause", func(f *finding.Finding, _ *enrichcache.Entry) { f.Metadata["running_images"] = "5" }, true},
		{"workload reach", func(f *finding.Finding, _ *enrichcache.Entry) { f.Metadata[asset.MetaWorkloadExposed] = "true" }, true},
		{"blank invalidation", func(_ *finding.Finding, e *enrichcache.Entry) { e.InputFP = "" }, true},
		{"unfinished", func(_ *finding.Finding, e *enrichcache.Entry) { e.InputFP = enrichcache.PendingBatchPrefix + "attempt" }, true},
		{"backstop", func(_ *finding.Finding, e *enrichcache.Entry) { e.EnrichedAt = gateNow.Add(-31 * time.Hour) }, true}, // past any finding's jittered backstop
		{"resolved", func(f *finding.Finding, _ *enrichcache.Entry) { f.ResolvedAt = gateNow }, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := base
			f.Metadata = maps.Clone(base.Metadata)
			entry := cachedFP(base, time.Minute)
			test.edit(&f, &entry)
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			cache.entries[f.ID] = entry
			reader := &sweepCheckReader{rows: map[string]finding.Finding{f.ID: f}}
			worker := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
			before := maps.Clone(cache.entries)
			got, err := checkTestIDs(&enrichmentSweepChecker{worker: worker, findings: reader}, t.Context(), f.Source, []string{f.ID, "missing"})
			require.NoError(t, err)
			require.Equal(t, test.want, len(got) == 1)
			if test.want {
				require.Equal(t, []string{f.ID}, got)
			}
			require.Equal(t, before, cache.entries, "checking must not publish freshness or clear an invalidation")
			require.Zero(t, cache.writes)
			require.ElementsMatch(t, []string{finding.SecretValidityKey, "base_layer_kev", "base_layer_cves", "running_images", "exposed_workloads", asset.MetaWorkloadExposed}, reader.keys)
		})
	}
}

func TestSweepCheckBoundsErrorsAndGraphContext(t *testing.T) {
	reader := &sweepCheckReader{rows: map[string]finding.Finding{}}
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	var ids []string
	for i := range 1025 {
		id := fmt.Sprintf("id-%04d", i)
		ids = append(ids, id)
		f := finding.Finding{ID: id, Source: "vm_vuln", Score: 30}
		reader.rows[id] = f
		cache.entries[id] = cachedFP(f, time.Minute)
	}
	worker := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
	checker := &enrichmentSweepChecker{worker: worker, findings: reader}
	got, err := checkTestIDs(checker, t.Context(), "vm_vuln", ids)
	require.NoError(t, err)
	require.Empty(t, got)
	require.Equal(t, []int{1025}, reader.calls)
	require.Equal(t, 9, cache.reads)
	require.ElementsMatch(t, []string{finding.SecretValidityKey, "affected_instances", "exposed_instances"}, reader.keys)
	cache.getErr = errors.New("cache offline")
	got, err = checkTestIDs(checker, t.Context(), "vm_vuln", ids[:2])
	require.NoError(t, err)
	require.ElementsMatch(t, ids[:2], got, "cache uncertainty must admit work")
	cache.getErr = nil
	reader.err = errors.New("source offline")
	got, err = checkTestIDs(checker, t.Context(), "vm_vuln", ids)
	require.ErrorContains(t, err, "source offline")
	require.Nil(t, got)
	reader.err, reader.extra = nil, true
	_, err = checkTestIDs(checker, t.Context(), "vm_vuln", ids[:1])
	require.ErrorContains(t, err, "unrequested")
	reader.extra = false
	ctx, cancel := context.WithCancel(t.Context())
	reader.after = cancel
	got, err = checkTestIDs(checker, ctx, "vm_vuln", ids[:1])
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)
	reader.after = nil

	f := reader.rows[ids[0]]
	f.ResourceID = "node"
	reader.rows[f.ID] = f
	graph := &flakyGraph{exposed: true, found: true}
	worker.graph = graph
	in, graphCtx := worker.fingerprintFor(t.Context(), f, enrichcache.GraphContext{})
	entry := cachedFP(f, time.Minute)
	entry.InputFP, entry.Graph = enrichcache.Fingerprint(in), graphCtx
	cache.entries[f.ID] = entry
	got, err = checkTestIDs(checker, t.Context(), f.Source, []string{f.ID})
	require.NoError(t, err)
	require.Empty(t, got)
	graph.fail = true
	got, err = checkTestIDs(checker, t.Context(), f.Source, []string{f.ID})
	require.NoError(t, err)
	require.Empty(t, got, "unknown graph signals retain the existing carry-forward policy")
	graph.fail, graph.exposed = false, false
	got, err = checkTestIDs(checker, t.Context(), f.Source, []string{f.ID})
	require.NoError(t, err)
	require.Equal(t, []string{f.ID}, got)
}

// A page whose checks outlast the budget returns the checked prefix only: its
// cursor ends at the last checked finding, it is not Done, and every finding
// past it is left for the next page rather than passed as checked.
func TestSweepCheckStopsAtItsBudgetWithoutPassingUncheckedFindings(t *testing.T) {
	reader := &sweepCheckReader{rows: map[string]finding.Finding{}}
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	var ids []string
	for i := range 1200 {
		id := fmt.Sprintf("id-%04d", i)
		ids = append(ids, id)
		if i%3 == 0 {
			// Resolved rows hold page positions but need no check.
			reader.rows[id] = finding.Finding{ID: id, Source: "vm_vuln", Score: 30, ResolvedAt: gateNow}
			continue
		}
		reader.rows[id] = finding.Finding{ID: id, Source: "vm_vuln"} // zero score: always needed
	}
	reader.ids = ids
	clock := gateNow
	worker := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
	checker := &enrichmentSweepChecker{worker: worker, findings: reader, now: func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}}
	page, needed, err := checker.Page(t.Context(), finding.SweepRange{Source: "vm_vuln"}, "", len(ids), gateNow)
	require.NoError(t, err)
	require.False(t, page.Done, "a page cut by its budget is not the end of the source")
	require.NotEmpty(t, page.IDs)
	require.Less(t, len(page.IDs), len(ids), "the budget must cut the page")
	require.Equal(t, page.IDs[len(page.IDs)-1], page.AfterID)
	require.Equal(t, ids[:len(page.IDs)], page.IDs, "the cursor covers a contiguous checked prefix")
	var open []string
	for _, id := range page.IDs {
		if reader.rows[id].ResolvedAt.IsZero() {
			open = append(open, id)
		}
	}
	require.Equal(t, open, needed, "every open finding the cursor passes was checked and admitted")
	require.True(t, reader.rows[page.AfterID].ResolvedAt.IsZero(), "the cut follows the last checked finding")

	// A deadline closer than the budget cuts the page earlier, but a page
	// always checks one finding, so a sweep cannot stall.
	deadline := time.Now().Add(time.Hour)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	checker.now = func() time.Time { return deadline.Add(-checkDeadlineReserve) }
	reader.ids = ids[1:]
	page, needed, err = checker.Page(ctx, finding.SweepRange{Source: "vm_vuln"}, "", len(ids), gateNow)
	require.NoError(t, err)
	require.Equal(t, []string{ids[1]}, page.IDs)
	require.Equal(t, []string{ids[1]}, needed)
	require.False(t, page.Done)
}

func TestSweepCheckDirtyRowsAreRehydratedBeforeScoring(t *testing.T) {
	f := finding.Finding{ID: "changed", Source: "fixture", Severity: finding.SeverityHigh, Score: 30}
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	cache.entries[f.ID] = cachedFP(f, time.Minute)
	entry := cache.entries[f.ID]
	entry.InputFP = ""
	cache.entries[f.ID] = entry
	projection := &sweepCheckReader{rows: map[string]finding.Finding{f.ID: f}}
	scorer := &batchWorkScorer{}
	worker := &EnrichWorker{cache: cache, enrich: scorer, now: func() time.Time { return gateNow }}
	got, err := checkTestIDs(&enrichmentSweepChecker{worker: worker, findings: projection}, t.Context(), f.Source, []string{f.ID})
	require.NoError(t, err)
	require.Equal(t, []string{f.ID}, got)
	f.Severity = finding.SeverityCritical // Change after the precheck.
	reader := &batchWorkReader{fakeFetcher: newFakeFetcher(f)}
	worker.findings = reader
	require.NoError(t, (&batchEnrichmentProcessor{worker: worker, findings: reader}).processAll(t, t.Context(), []enrichwork.Input{{ID: f.ID, Source: f.Source}}))
	require.Equal(t, cachedFP(f, time.Minute).InputFP, cache.entries[f.ID].InputFP)
	require.Equal(t, []string{f.ID}, scorer.ids)
}

// A drift page reads its graph inputs once per enrich-page-sized slice, never
// once per finding: the findings below sit on packages the graph cannot place,
// each slice reads exactly its own resources' privesc counts and exposure, and
// every finding answers from its own slice's read. Resolved findings need no
// check and start no read of their own.
func TestSweepCheck_GraphReadsAreBoundedPerPage(t *testing.T) {
	const n = 2*enrich.MaxBatchFindings + 44
	reader := &sweepCheckReader{rows: map[string]finding.Finding{}}
	var ids []string
	var want [][]string
	for i := range n {
		id := fmt.Sprintf("id-%04d", i)
		ids = append(ids, id)
		resource := fmt.Sprintf("pkg:npm/p%d@1.0.0", i/50) // packages span slice boundaries
		reader.rows[id] = finding.Finding{ID: id, Source: "supply_chain", ResourceID: resource, Score: 30}
		if i%enrich.MaxBatchFindings == 0 {
			want = append(want, nil)
		}
		if last := &want[len(want)-1]; !slices.Contains(*last, resource) {
			*last = append(*last, resource)
		}
	}
	graph := &privescPagedGraph{}
	worker := &EnrichWorker{cache: &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}, graph: graph, now: func() time.Time { return gateNow }}
	checker := &enrichmentSweepChecker{worker: worker, findings: reader}
	_, err := checkTestIDs(checker, t.Context(), "supply_chain", ids)
	require.NoError(t, err)
	require.Len(t, want, 3)
	require.Equal(t, want, graph.preloads, "one privesc read per slice of %d findings, of that slice's resources", enrich.MaxBatchFindings)
	require.Equal(t, want, graph.exposure, "one exposure read per slice, of that slice's resources")
	require.Zero(t, graph.alone, "every finding answers from its own slice's read")

	for id, f := range reader.rows {
		f.ResolvedAt = gateNow
		reader.rows[id] = f
	}
	graph.preloads, graph.exposure = nil, nil
	_, err = checkTestIDs(checker, t.Context(), "supply_chain", ids)
	require.NoError(t, err)
	require.Empty(t, graph.preloads, "resolved findings read no graph inputs")
	require.Empty(t, graph.exposure)
	require.Zero(t, graph.alone)
}

// The drift check reads a supply-chain finding's stored reason, so it hashes
// repository SBOM coverage exactly as the worker does: a coverage drop admits
// a contained package, and an unchanged coverage admits nothing.
func TestSweepCheckHashesRepoSBOMCoverageLikeTheWorker(t *testing.T) {
	f := finding.Finding{ID: "id", Source: "supply_chain", Type: "vulnerable_dependency", CheckID: "GO-2024-0001",
		ResourceID: "pkg:golang/golang.org/x/net@v0.27.0", Severity: finding.SeverityHigh, Score: 30,
		MustFixReason: enrich.RepoSBOMCoverageReasons()[0]}
	in := fingerprintInput(f)
	in.RepoSBOMCoverage = "full"
	for _, tc := range []struct {
		name string
		cov  asset.RepoSBOMCoverage
		want bool
	}{{"coverage unchanged", sbomFull, false}, {"coverage dropped", sbomPartial, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			cache.entries[f.ID] = enrichcache.Entry{FindingID: f.ID, InputFP: enrichcache.Fingerprint(in), EnrichedAt: gateNow.Add(-time.Minute)}
			reader := &sweepCheckReader{rows: map[string]finding.Finding{f.ID: f}}
			worker := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow },
				coverage: &stickySBOMCoverage{src: &scriptedSBOMCoverage{cov: tc.cov}}}
			got, err := checkTestIDs(&enrichmentSweepChecker{worker: worker, findings: reader}, t.Context(), f.Source, []string{f.ID})
			require.NoError(t, err)
			require.Equal(t, tc.want, len(got) == 1)
			require.Equal(t, enrich.RepoSBOMCoverageReasons(), reader.reasons)
		})
	}
}

// A logic bump misses every finding's change-gate at once, and the drift check
// admitted all of them: the v36 bump re-scored ~97,000 findings in two hours
// through the drift sweep, around the re-enrichment pass's budget. A miss
// caused only by the version (context unchanged, inside the backstop) is left
// to the budgeted pass; anything that really moved is still admitted. The
// check writes nothing, so a skipped finding keeps its old logic version and
// stays counted as stale; once the pass admits it, the worker re-scores it
// (TestEnrichWorker_VersionBumpOnly_SameBand_SkipsDecideAndAlert).
func TestSweepCheckLeavesLogicOnlyStaleToTheBudgetedPass(t *testing.T) {
	base := finding.Finding{ID: "id", Source: "vm_vuln", Type: "vulnerability", CheckID: "cve",
		ResourceID: "resource", Severity: finding.SeverityHigh, Score: 30}
	tests := []struct {
		name string
		edit func(*finding.Finding, *enrichcache.Entry)
		want bool
	}{
		{"logic only", func(*finding.Finding, *enrichcache.Entry) {}, false},
		{"logic and inputs moved", func(f *finding.Finding, _ *enrichcache.Entry) { f.Severity = finding.SeverityCritical }, true},
		{"logic and context fingerprint differs", func(_ *finding.Finding, e *enrichcache.Entry) { e.ContextFP = "other-context" }, true},
		{"logic past the backstop", func(_ *finding.Finding, e *enrichcache.Entry) { e.EnrichedAt = gateNow.Add(-31 * time.Hour) }, true},
		{"logic and explicitly invalidated", func(_ *finding.Finding, e *enrichcache.Entry) { e.InputFP = "" }, true},
		{"logic and an unfinished batch", func(_ *finding.Finding, e *enrichcache.Entry) {
			e.InputFP = enrichcache.PendingBatchPrefix + "attempt"
		}, true},
		{"logic and never scored", func(f *finding.Finding, _ *enrichcache.Entry) { f.Score = 0 }, true},
		{"no stored context fingerprint", func(_ *finding.Finding, e *enrichcache.Entry) { e.ContextFP = "" }, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := base
			entry := versionOnlyEntry(base, enrich.BandHigh, time.Minute)
			test.edit(&f, &entry)
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			cache.entries[f.ID] = entry
			reader := &sweepCheckReader{rows: map[string]finding.Finding{f.ID: f}}
			worker := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
			got, err := checkTestIDs(&enrichmentSweepChecker{worker: worker, findings: reader}, t.Context(), f.Source, []string{f.ID})
			require.NoError(t, err)
			require.Equal(t, test.want, len(got) == 1)
			require.Equal(t, entry, cache.entries[f.ID], "the check never re-stamps a stale verdict as fresh")
			require.Zero(t, cache.writes)
		})
	}
}
