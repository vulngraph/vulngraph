package finding

import (
	"context"
	"fmt"
)

// SweepRange fixes a finite enumeration range; it does not freeze row contents.
type SweepRange struct {
	Source    string `json:"source"`
	ThroughID string `json:"through_id"`
}

type SweepKeyPage struct {
	IDs     []string
	AfterID string
	Done    bool
	// EnrichedAfterCutoff reports that the page held an open finding enriched
	// after the pass's cutoff. A drift check leaves such a finding to a later
	// pass, so a pass that met one has not checked every finding.
	EnrichedAfterCutoff bool
}

type sweepKeyRepo interface {
	SweepCandidates(context.Context, SweepRange, string, int, Filter) (SweepKeyPage, []string, error)
	SweepRanges(context.Context) ([]SweepRange, error)
	SweepKeys(context.Context, SweepRange, string, int) (SweepKeyPage, error)
	BySourceIDs(context.Context, string, []string) ([]Finding, error)
	EligibleSweepKeys(context.Context, string, []string, Filter) ([]string, error)
}

func (s *Service) EligibleSweepKeys(ctx context.Context, source string, ids []string, filter Filter) ([]string, error) {
	r, ok := s.repo.(sweepKeyRepo)
	if !ok {
		return nil, fmt.Errorf("EligibleSweepKeys: source-key paging unavailable")
	}
	return r.EligibleSweepKeys(ctx, source, ids, filter)
}

func (s *Service) SweepRanges(ctx context.Context) ([]SweepRange, error) {
	r, ok := s.repo.(sweepKeyRepo)
	if !ok {
		return nil, fmt.Errorf("SweepRanges: source-key paging unavailable")
	}
	return r.SweepRanges(ctx)
}

func (s *Service) SweepKeys(ctx context.Context, scope SweepRange, after string, limit int) (SweepKeyPage, error) {
	r, ok := s.repo.(sweepKeyRepo)
	if !ok {
		return SweepKeyPage{}, fmt.Errorf("SweepKeys: source-key paging unavailable")
	}
	return r.SweepKeys(ctx, scope, after, limit)
}

func (s *Service) BySourceIDs(ctx context.Context, source string, ids []string) ([]Finding, error) {
	r, ok := s.repo.(sweepKeyRepo)
	if !ok {
		return nil, fmt.Errorf("BySourceIDs: source-key paging unavailable")
	}
	return r.BySourceIDs(ctx, source, ids)
}

func (s *Service) SweepCandidates(ctx context.Context, scope SweepRange, after string, limit int, filter Filter) (SweepKeyPage, []string, error) {
	r, ok := s.repo.(sweepKeyRepo)
	if !ok {
		return SweepKeyPage{}, nil, fmt.Errorf("SweepCandidates: source-key paging unavailable")
	}
	return r.SweepCandidates(ctx, scope, after, limit, filter)
}
