package finding

import (
	"context"
	"fmt"
)

// RankResources returns the resources with open findings that match sel, in
// its order: the Assets page's risk and finding-count sorts and risk filters.
func (s *Service) RankResources(ctx context.Context, sel RankSelect) ([]RankedResource, error) {
	out, err := s.repo.RankResources(ctx, sel)
	if err != nil {
		return nil, fmt.Errorf("RankResources: %w", err)
	}
	return out, nil
}

// TopFindingByResource returns each resource's worst open finding and the
// signals across its open findings, for a page of assets.
func (s *Service) TopFindingByResource(ctx context.Context, ids []string) (map[string]TopFinding, error) {
	out, err := s.repo.TopFindingByResource(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("TopFindingByResource: %w", err)
	}
	return out, nil
}
