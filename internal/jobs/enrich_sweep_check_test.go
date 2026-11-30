package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type sweepCheckReader struct {
	rows  map[string]finding.Finding
	ids   []string
	calls []int
	keys  []string
	err   error
	after func()
	extra bool
}

func (r *sweepCheckReader) EnrichmentCheckPage(_ context.Context, scope finding.SweepRange, _ string, limit int, _ time.Time, keys []string) (finding.SweepKeyPage, []finding.EnrichmentCheck, error) {
	r.calls = append(r.calls, limit)
	r.keys = keys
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
		out = append(out, finding.EnrichmentCheck{ID: f.ID, Source: f.Source, Type: f.Type, Severity: f.Severity, ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt, Score: f.Score, KnownExploited: f.KnownExploited, Metadata: maps.Clone(f.Metadata)})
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
		{"blank invalidation", func(_ *finding.Finding, e *enrichcache.Entry) { e.InputFP = "" }, true},
		{"unfinished", func(_ *finding.Finding, e *enrichcache.Entry) { e.InputFP = enrichcache.PendingBatchPrefix + "attempt" }, true},
		{"backstop", func(_ *finding.Finding, e *enrichcache.Entry) { e.EnrichedAt = gateNow.Add(-24 * time.Hour) }, true},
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
			require.ElementsMatch(t, []string{finding.SecretValidityKey, "base_layer_kev", "base_layer_cves", "running_images", "exposed_workloads"}, reader.keys)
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
	require.NoError(t, (&batchEnrichmentProcessor{worker: worker, findings: reader}).ProcessEnrichment(t.Context(), []enrichwork.Input{{ID: f.ID, Source: f.Source}}))
	require.Equal(t, cachedFP(f, time.Minute).InputFP, cache.entries[f.ID].InputFP)
	require.Equal(t, []string{f.ID}, scorer.ids)
}
