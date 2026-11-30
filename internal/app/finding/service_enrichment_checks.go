package finding

import (
	"context"
	"fmt"
	"time"
)

type enrichmentCheckRepo interface {
	EnrichmentCheckPage(context.Context, SweepRange, string, int, time.Time, []string) (SweepKeyPage, []EnrichmentCheck, error)
}

func (s *Service) EnrichmentCheckPage(ctx context.Context, scope SweepRange, after string, limit int, before time.Time, keys []string) (SweepKeyPage, []EnrichmentCheck, error) {
	r, ok := s.repo.(enrichmentCheckRepo)
	if !ok {
		return SweepKeyPage{}, nil, fmt.Errorf("EnrichmentCheckPage: narrow change-gate reader unavailable")
	}
	return r.EnrichmentCheckPage(ctx, scope, after, limit, before, keys)
}
