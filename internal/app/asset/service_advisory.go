package asset

import (
	"context"
	"fmt"
)

// DependencyPackages returns the package assets repoID's SBOM lists, at most
// limit of them; truncated says there were more.
func (s *Service) DependencyPackages(ctx context.Context, repoID string, limit int) (pkgs []Asset, truncated bool, err error) {
	ids, err := s.repo.DependencyPackageIDs(ctx, repoID, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("DependencyPackages: %w", err)
	}
	if len(ids) > limit {
		ids, truncated = ids[:limit], true
	}
	if len(ids) == 0 {
		return nil, false, nil
	}
	pkgs, err = s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, false, fmt.Errorf("DependencyPackages: %w", err)
	}
	return pkgs, truncated, nil
}
