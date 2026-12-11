package enrich

import (
	"context"
	"fmt"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// MaxBatchFindings bounds retained evaluated outputs. Scheduling owns aggregate
// concurrency; this method evaluates sequentially inside one admitted work unit.
const MaxBatchFindings = 128

type preparedEnrichment struct {
	finding    finding.Finding
	score      Score
	trustEntry string
}

// FactorWrite contains one finding's measured factor output.
type FactorWrite struct {
	FindingID  string
	ResourceID string
	Score      Score
}

type factorBatchWriter interface {
	WriteFactorBatch(context.Context, []FactorWrite) error
}

// EnrichBatch shares scoring, unknown-input and consistency semantics with
// Enrich, while persisting bounded batches. A failure returns no successful
// results. The two output tables are not an atomic transaction: a failed write
// can leave a visible prefix, and the caller must retry before checkpointing.
// It does not replace durable scheduling or per-finding execution ownership.
func (s *Service) EnrichBatch(ctx context.Context, rows []finding.Finding) ([]Score, error) {
	if len(rows) > MaxBatchFindings {
		return nil, fmt.Errorf("EnrichBatch: %d findings exceeds limit %d", len(rows), MaxBatchFindings)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if _, ok := s.signals.(factorBatchWriter); !ok {
		return nil, fmt.Errorf("EnrichBatch: factor batch writer unavailable")
	}
	seen := make(map[string]struct{}, len(rows))
	for _, f := range rows {
		if f.ID == "" {
			return nil, fmt.Errorf("EnrichBatch: empty finding ID")
		}
		if _, ok := seen[f.ID]; ok {
			return nil, fmt.Errorf("EnrichBatch: duplicate finding ID %q", f.ID)
		}
		seen[f.ID] = struct{}{}
		if f.Resolved() {
			return nil, fmt.Errorf("EnrichBatch: resolved finding %q", f.ID)
		}
		if f.AlertOnly() {
			return nil, fmt.Errorf("EnrichBatch: %s: %w", f.ID, ErrAlertOnly)
		}
	}
	sources := s.scoringSources(ctx, rows)
	prepared := make([]preparedEnrichment, 0, len(rows))
	for _, f := range rows {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("EnrichBatch: interrupted: %w", err)
		}
		result, err := s.prepare(ctx, f, sources)
		if err != nil {
			return nil, fmt.Errorf("EnrichBatch: finding %s: %w", f.ID, err)
		}
		prepared = append(prepared, result)
	}
	// The first evaluation may precede the last by seconds. Re-read all CVEs
	// immediately before publication; do not erase a KEV update while buffering.
	var cves []string
	for _, p := range prepared {
		if !p.finding.KnownExploited && findingCVE(p.finding) != "" {
			cves = append(cves, p.finding.ID)
		}
	}
	if len(cves) > 0 {
		latest, err := s.findings.ByIDs(ctx, cves)
		if err != nil {
			return nil, fmt.Errorf("EnrichBatch: re-read KEV: %w", err)
		}
		flagged := make(map[string]bool, len(latest))
		for _, f := range latest {
			flagged[f.ID] = f.KnownExploited
		}
		for i := range prepared {
			if !flagged[prepared[i].finding.ID] || prepared[i].finding.KnownExploited {
				continue
			}
			f := prepared[i].finding
			f.KnownExploited = true
			p, err := s.prepare(ctx, f, sources)
			if err != nil {
				return nil, fmt.Errorf("EnrichBatch: refreshed KEV: %w", err)
			}
			prepared[i] = p
		}
	}
	if err := s.persist(ctx, prepared); err != nil {
		return nil, err
	}
	scores := make([]Score, len(prepared))
	for i, p := range prepared {
		scores[i] = p.score
	}
	return scores, nil
}

func (s *Service) persist(ctx context.Context, rows []preparedEnrichment) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("Enrich: evaluation interrupted: %w", err)
	}
	enrichments := make([]finding.Enrichment, len(rows))
	factors := make([]FactorWrite, len(rows))
	for i, p := range rows {
		enrichments[i] = finding.EnrichmentOf(p.finding)
		factors[i] = FactorWrite{FindingID: p.finding.ID, ResourceID: p.finding.ResourceID, Score: p.score}
	}
	var recordErr, factorsErr error
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		defer func() {
			if p := recover(); p != nil {
				recordErr = fmt.Errorf("panic recording finding: %v", p)
			}
		}()
		recordErr = s.findings.RecordEnrichment(ctx, enrichments)
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if p := recover(); p != nil {
				factorsErr = fmt.Errorf("panic writing factors: %v", p)
			}
		}()
		if len(factors) == 1 {
			f := factors[0]
			factorsErr = s.signals.WriteFactors(ctx, f.FindingID, f.ResourceID, f.Score)
		} else {
			factorsErr = s.signals.(factorBatchWriter).WriteFactorBatch(ctx, factors)
		}
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if p := recover(); p != nil {
				log.FromContext(ctx).Error().Any("panic", p).Msg("enrich: belief batch panicked; remaining beliefs unmeasured")
			}
		}()
		for _, p := range rows {
			s.formPreparedBelief(ctx, p)
		}
	}()
	wg.Wait()
	if recordErr != nil {
		return fmt.Errorf("Enrich: record finding: %w", recordErr)
	}
	if factorsErr != nil {
		return fmt.Errorf("Enrich: write factors: %w", factorsErr)
	}
	return nil
}

func (s *Service) formPreparedBelief(ctx context.Context, p preparedEnrichment) {
	if s.beliefs == nil || p.finding.ResourceID == "" {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			log.FromContext(ctx).Error().Any("panic", v).Str("finding_id", p.finding.ID).Msg("enrich: form belief panicked; skipped")
		}
	}()
	f := p.finding
	in := BeliefInput{FindingID: f.ID, ResourceID: f.ResourceID, Score: f.Score, Band: f.ScoreBand,
		MustFixClass: f.MustFixClass, MustFixReason: f.MustFixReason, TrustEntry: p.trustEntry,
		PageFloor: hasPageFloor(p.score.Factors), HighFloor: hasReachIndependentHighFloor(p.score.Factors)}
	if err := s.beliefs.FormBelief(ctx, in); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", f.ID).Msg("enrich: form belief failed")
	}
}
