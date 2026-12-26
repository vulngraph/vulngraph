package jobs

import (
	"context"
	"fmt"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// RepoSBOMCoverageReader reports how many repository SBOMs were read.
// asset.Service implements it.
type RepoSBOMCoverageReader interface {
	RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error)
}

// stickySBOMCoverage remembers the last coverage a read answered, as
// stickyCorrelation does for the sweep marker: the fingerprint hashes it, so a
// transient read error must not flip every package finding's fingerprint and
// then flip it back on the next good read. Before any successful read it is
// still an error.
type stickySBOMCoverage struct {
	src RepoSBOMCoverageReader

	mu    sync.Mutex
	known bool
	full  bool
}

func (s *stickySBOMCoverage) fullyRead(ctx context.Context) (bool, error) {
	cov, err := s.src.RepoSBOMCoverage(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if s.known {
			return s.full, nil
		}
		return false, fmt.Errorf("stickySBOMCoverage: %w", err)
	}
	s.known, s.full = true, cov.FullyRead()
	return s.full, nil
}

// repoSBOMCoverage returns nil, not a typed nil, when no asset service is
// wired.
func repoSBOMCoverage(assets *asset.Service) *stickySBOMCoverage {
	if assets == nil {
		return nil
	}
	return &stickySBOMCoverage{src: assets}
}

// repoSBOMCoverageFor is the fingerprint's coverage term for a finding: "full"
// or "partial" only for a supply-chain finding whose stored must-fix reason
// turned on whether every repository SBOM was read (contained on a full read,
// or unknown because the repository lineage was unread;
// enrich.RestsOnRepoSBOMCoverage). Coverage is one estate-wide flag, so
// hashing it into every package would re-enrich the whole package set each
// time one repository's SBOM read failed. Every other finding gets "", as
// does an unread coverage before any good read: the classifier's own read
// fails the same way and reads the class unknown. The term follows the reason
// stored before the visit, so a finding whose reason moves into or out of that
// set is enriched once more on its next visit, and is then stable.
func (w *EnrichWorker) repoSBOMCoverageFor(ctx context.Context, f finding.Finding) string {
	if w.coverage == nil || f.Source != "supply_chain" || !enrich.RestsOnRepoSBOMCoverage(f.MustFixReason) {
		return ""
	}
	full, err := w.coverage.fullyRead(ctx)
	switch {
	case err != nil:
		return ""
	case full:
		return "full"
	}
	return "partial"
}
