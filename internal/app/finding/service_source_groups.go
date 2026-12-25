package finding

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SourceGrouper returns the source group of each package resource id that
// has one; an id with none is absent. asset.Service implements it, so findings
// group binary siblings by the notion the Assets list uses
// (asset.SourceGroupKey).
type SourceGrouper interface {
	SourceGroupsByID(ctx context.Context, ids []string) (map[string]asset.SourceGroupLabel, error)
}

// WithSourceGroups wires the source group lookup. Call once at construction.
func (s *Service) WithSourceGroups(g SourceGrouper) *Service {
	s.sourceGroups = g
	return s
}

// SourceGroups maps each supply-chain package finding's resource in fs to its
// source group, so a list can fold the binary siblings that carry one CVE of
// one source package into one row. known is false when no lookup is wired or
// the read failed: no row is then grouped, and a reader must not take the
// rows for distinct source packages.
func (s *Service) SourceGroups(ctx context.Context, fs []Finding) (groups map[string]asset.SourceGroupLabel, known bool) {
	if s.sourceGroups == nil {
		return nil, false
	}
	seen := map[string]bool{}
	var ids []string
	for _, f := range fs {
		if isPackageFinding(f) && !seen[f.ResourceID] {
			seen[f.ResourceID] = true
			ids = append(ids, f.ResourceID)
		}
	}
	if len(ids) == 0 {
		return map[string]asset.SourceGroupLabel{}, true
	}
	groups, err := s.sourceGroups.SourceGroupsByID(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("packages", len(ids)).
			Msg("finding: source group read failed; binary siblings are not grouped")
		return nil, false
	}
	return groups, true
}

// isPackageFinding reports a supply-chain finding on a package resource, the
// only kind a source group applies to.
func isPackageFinding(f Finding) bool {
	return f.Source == "supply_chain" && f.ResourceType == "package" && f.ResourceID != "" && f.CheckID != ""
}
