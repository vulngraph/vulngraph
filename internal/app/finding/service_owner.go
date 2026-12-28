package finding

import (
	"context"
	"fmt"
	"maps"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// OwnerConfigSource serves the operator's owner alias groups
// (ownerconfig.Service).
type OwnerConfigSource interface {
	OwnerConfig(ctx context.Context) (asset.OwnerConfig, error)
}

// WithOwnerConfig makes the owner filter and the owner facet fold owners
// through the operator's alias groups.
func (s *Service) WithOwnerConfig(src OwnerConfigSource) *Service { s.ownerCfg = src; return s }

func (s *Service) ownerConfig(ctx context.Context) (asset.OwnerConfig, error) {
	if s.ownerCfg == nil {
		return asset.OwnerConfig{}, nil
	}
	c, err := s.ownerCfg.OwnerConfig(ctx)
	if err != nil {
		return asset.OwnerConfig{}, fmt.Errorf("owner configuration: %w", err)
	}
	return c, nil
}

// withOwnerMatch sets f.OwnerIn from f.Owner: every label of its alias group.
// An unreadable alias map is an error: filtering on the bare label would
// answer as though the team's other labels owned nothing.
func (s *Service) withOwnerMatch(ctx context.Context, f Filter) (Filter, error) {
	if f.Owner == "" || f.Owner == OwnerUnowned {
		return f, nil
	}
	cfg, err := s.ownerConfig(ctx)
	if err != nil {
		return Filter{}, err
	}
	f.OwnerIn = cfg.Aliases.MatchKeys(f.Owner)
	return f, nil
}

// foldOwners keys the owner facet by asset.NormalizeOwner (a row enriched
// before the email fold may still hold "jane.doe@example.com") and merges the
// labels of one alias group under its canonical name, so by_owner never lists
// one owner in two forms. The snapshot's map is shared, so the fold is a copy.
// An unreadable alias map still folds the forms; only the groups are left
// unmerged, and each count is still true of the label it is keyed by.
func (s *Service) foldOwners(ctx context.Context, sum Summary) Summary {
	cfg, err := s.ownerConfig(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("findings summary: owner alias groups not merged")
		cfg = asset.OwnerConfig{}
	}
	sum.OwnerConfigKnown = s.ownerCfg != nil && err == nil
	folded := make(map[string]int, len(sum.ByOwner))
	for owner, n := range sum.ByOwner {
		if owner == "" || owner == OwnerUnowned {
			folded[owner] += n
			continue
		}
		folded[cfg.Aliases.Canonical(asset.NormalizeOwner(owner))] += n
	}
	if maps.Equal(folded, sum.ByOwner) {
		return sum
	}
	sum.ByOwner = folded
	return sum
}
