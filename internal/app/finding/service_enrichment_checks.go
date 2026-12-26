package finding

import (
	"context"
	"fmt"
	"time"
)

type enrichmentCheckRepo interface {
	EnrichmentCheckPage(context.Context, SweepRange, string, int, time.Time, []string, []string) (SweepKeyPage, []EnrichmentCheck, error)
}

// reasonPrefixes selects the stored must-fix reasons the page returns
// (EnrichmentCheck.MustFixReason); nil returns none.
func (s *Service) EnrichmentCheckPage(ctx context.Context, scope SweepRange, after string, limit int, before time.Time, keys, reasonPrefixes []string) (SweepKeyPage, []EnrichmentCheck, error) {
	r, ok := s.repo.(enrichmentCheckRepo)
	if !ok {
		return SweepKeyPage{}, nil, fmt.Errorf("EnrichmentCheckPage: narrow change-gate reader unavailable")
	}
	return r.EnrichmentCheckPage(ctx, scope, after, limit, before, keys, reasonPrefixes)
}
