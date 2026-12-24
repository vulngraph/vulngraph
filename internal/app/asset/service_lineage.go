package asset

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// LineageSources and LineageTargets return distinct typed endpoints within the
// requested cap. A truncated read cannot prove the absence of another path.
// Edge properties and the opposite endpoint are deliberately not loaded.
func (s *Service) LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error) {
	return s.repo.LineageSources(ctx, ids, edgeType, limit)
}

func (s *Service) LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error) {
	return s.repo.LineageTargets(ctx, ids, edgeType, limit)
}

// RepoSBOMCoverage says how many repositories had their SBOM read, so a caller
// reading depends_on edges can tell "no repository depends on it" from "the
// repositories that might were never read".
//
// It is estate-wide and enrichment asks it per package finding, so a
// successful read is reused for sbomCoverageTTL; a failed read is not.
func (s *Service) RepoSBOMCoverage(ctx context.Context) (RepoSBOMCoverage, error) {
	now := s.now()
	c := &s.sbomCoverage
	c.mu.Lock()
	if !c.at.IsZero() && now.Sub(c.at) < sbomCoverageTTL {
		cov := c.cov
		c.mu.Unlock()
		return cov, nil
	}
	c.mu.Unlock()
	cov, err := s.repo.RepoSBOMCoverage(ctx)
	if err != nil {
		return RepoSBOMCoverage{}, fmt.Errorf("RepoSBOMCoverage: %w", err)
	}
	c.mu.Lock()
	c.at, c.cov = now, cov
	c.mu.Unlock()
	return cov, nil
}

// sbomCoverageTTL bounds how long a coverage read is reused. A GitHub sync
// moves coverage at most once per sync interval, so a minute is far inside it.
const sbomCoverageTTL = time.Minute

type sbomCoverageCache struct {
	mu  sync.Mutex
	at  time.Time
	cov RepoSBOMCoverage
}

func (s *Service) AnyConfirmedExposure(ctx context.Context, ids []string) (bool, error) {
	return s.repo.AnyConfirmedExposure(ctx, ids)
}

func (s *Service) ConfirmedExposureIDs(ctx context.Context, ids []string) ([]string, error) {
	return s.repo.ConfirmedExposureIDs(ctx, ids)
}
