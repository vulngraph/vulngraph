package enrich

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// BackfillResult is what a backfill did with each row (by finding id):
// Filled rows hold the field's current value (rewritten, or already right),
// Drifted rows had a checked column move, so the field reading it must be
// re-scored, and Unmeasured rows could not be read and are left for the next
// walk, still reading unknown.
type BackfillResult struct {
	Filled, Drifted, Unmeasured []string
}

// backfillCarry is how far past the stored row's version a backfilled row
// is stamped. finding_enrichment keeps the newest enriched_at per id, so the
// backfilled row supersedes the one it copies, and any enrichment prepared
// after that row was written, which always stamps later, supersedes it.
//
// The KEV refresh carries a row forward too (jobs.KEVWorker.flag), stamped
// now rather than past the row it copies: if it lands between this page's
// read and its write, the newer KEV row wins and the row keeps reading the
// unknown it held (never clean) until its next enrichment, within the
// freshness backstop; if a backfill lands after a KEV write it read, it
// carries the flag forward. Neither publishes a verdict the other did not
// read.
const backfillCarry = time.Millisecond

// Backfill fills field f for rows, each read just before, without re-scoring
// (ADR 116): it recomputes only f's columns, writes the columns f's backfill
// declares (enrichcache.Backfill.Writes) over the stored row carried forward
// as it stands, and hands a row whose checked column moved to a re-score.
// A failed read leaves its rows unmeasured, never written as clean.
func (s *Service) Backfill(ctx context.Context, f enrichcache.Field, rows []finding.Finding) (BackfillResult, error) {
	if len(rows) > MaxBatchFindings {
		return BackfillResult{}, fmt.Errorf("Backfill: %d findings exceeds limit %d", len(rows), MaxBatchFindings)
	}
	switch f {
	case enrichcache.FieldDependents:
		return s.backfillDependents(ctx, rows)
	}
	return BackfillResult{}, fmt.Errorf("Backfill: no backfill for field %s", f)
}

// backfillDependents re-measures dependents (dependentsOf, the read
// assessSafety makes) for a page in two reads: the seeds and the dependent
// edges into them. dependents_read is written; a dependents count that moved
// is drift, because the safety class reads it.
func (s *Service) backfillDependents(ctx context.Context, rows []finding.Finding) (BackfillResult, error) {
	var res BackfillResult
	ids := pageResources(rows)
	seeds, edges, err := s.dependentsPage(ctx, ids)
	var writes []finding.Enrichment
	for _, f := range rows {
		switch {
		case f.EnrichedAt.Year() < 2000:
			// No stored row to carry forward (a finding with no
			// finding_enrichment row reads the LEFT JOIN's epoch, not Go's
			// zero time): a full enrichment computes it.
			res.Drifted = append(res.Drifted, f.ID)
			continue
		case f.ResourceID == "" || s.safety == nil:
			// assessSafety measures nothing here; the stored verdict is unknown.
		case err != nil:
			res.Unmeasured = append(res.Unmeasured, f.ID)
			continue
		}
		var read string
		var count uint16
		if f.ResourceID != "" && s.safety != nil {
			m := dependentsOf(seeds[f.ResourceID], edges[f.ResourceID])
			read, count = finding.DependentsReadOf(m.Known, m.LowerBound), clampU16(m.Count)
		}
		switch {
		case count != f.Dependents:
			res.Drifted = append(res.Drifted, f.ID)
		case read == f.DependentsRead:
			res.Filled = append(res.Filled, f.ID)
		default:
			e := finding.EnrichmentOf(f)
			e.DependentsRead = read
			e.EnrichedAt = f.EnrichedAt.Add(backfillCarry)
			writes = append(writes, e)
			res.Filled = append(res.Filled, f.ID)
		}
	}
	if len(writes) > 0 {
		if err := s.findings.RecordEnrichment(ctx, writes); err != nil {
			return BackfillResult{}, fmt.Errorf("Backfill: %w", err)
		}
	}
	return res, nil
}

// pageResources is the page's distinct resource ids, sorted.
func pageResources(rows []finding.Finding) []string {
	var ids []string
	for _, f := range rows {
		if f.ResourceID != "" {
			ids = append(ids, f.ResourceID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// dependentsPage reads the seed rows and the dependent edges into ids: one
// read each when the provider batches, else one per resource. A resource
// the inventory lacks is the zero asset, as assessSafety's seed is. Any
// failed read fails the page.
func (s *Service) dependentsPage(ctx context.Context, ids []string) (map[string]asset.Asset, map[string][]asset.Edge, error) {
	seeds := map[string]asset.Asset{}
	edges := map[string][]asset.Edge{}
	if len(ids) == 0 || s.safety == nil {
		return seeds, edges, nil
	}
	r, rok := s.safety.(seedBatchReader)
	b, bok := s.safety.(safetyEdgeBatcher)
	if rok && bok {
		rows, err := r.ByIDs(ctx, ids)
		if err != nil {
			return nil, nil, fmt.Errorf("dependentsPage: seeds: %w", err)
		}
		for _, a := range rows {
			seeds[a.ID] = a
		}
		in, err := b.EdgesIntoTypesBatch(ctx, ids, dependentEdgeTypes)
		if err != nil {
			return nil, nil, fmt.Errorf("dependentsPage: edges: %w", err)
		}
		for _, e := range in {
			edges[e.DstID] = append(edges[e.DstID], e)
		}
		return seeds, edges, nil
	}
	for _, id := range ids {
		a, err := s.safety.Get(ctx, id)
		if err != nil && !errors.Is(err, asset.ErrNotFound) {
			return nil, nil, fmt.Errorf("dependentsPage: seed: %w", err)
		}
		seeds[id] = a
		in, err := s.safety.EdgesIntoTypes(ctx, id, dependentEdgeTypes)
		if err != nil {
			return nil, nil, fmt.Errorf("dependentsPage: edges: %w", err)
		}
		edges[id] = in
	}
	return seeds, edges, nil
}
