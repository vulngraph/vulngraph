package asset

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/purl"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// inheritRekeyedDiscovery gives a package node written for the first time
// under its release-scoped purl (ADR 057) the first discovery of the node it
// was keyed by before: it is the same package re-keyed, not a new one, so
// drift's new-asset feed and its age must not restart. byID holds the first
// observations already read for the chunk; only nodes absent from it are
// looked up again, so a node already stored costs nothing. A failed lookup
// leaves them as new, which is what they were before this existed.
func (s *Service) inheritRekeyedDiscovery(ctx context.Context, chunk []Asset, byID map[string]time.Time) {
	legacyOf := map[string]string{}
	seen := map[string]bool{}
	var legacy []string
	for _, a := range chunk {
		if a.Type != "package" {
			continue
		}
		if _, stored := byID[a.ID]; stored {
			continue
		}
		if old, ok := purl.WithoutDistro(a.ID); ok {
			// Two releases' nodes of one package share the old id: ask once.
			if !seen[old] {
				seen[old] = true
				legacy = append(legacy, old)
			}
			legacyOf[a.ID] = old
		}
	}
	if len(legacy) == 0 {
		return
	}
	prev, err := s.firstObservationTimes(ctx, legacy)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("packages", len(legacy)).
			Msg("asset: re-keyed packages' first discovery unreadable; they read as newly discovered")
		return
	}
	for id, old := range legacyOf {
		if at, ok := prev[old]; ok {
			byID[id] = at
		}
	}
}
