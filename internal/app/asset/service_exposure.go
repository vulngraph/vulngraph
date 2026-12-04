package asset

import (
	"context"
	"fmt"
	"time"
)

// ExposureRetractionLimit bounds one retraction. A larger withdrawal is left
// to the edge freshness window, like every other edge.
const ExposureRetractionLimit = 200

// ExposureLookupRows and ExposureLookupBytes bound one source-ID probe.
const ExposureLookupRows = 1024
const ExposureLookupBytes = 1 << 20

type exposureRepo interface {
	StaleExposureSources(context.Context, time.Time, []string) ([]string, error)
	RetractExposure(context.Context, []string, time.Time) error
}

// StaleExposureSources returns the assets whose internet exposure edge has a
// live version written before the cutoff.
func (s *Service) StaleExposureSources(ctx context.Context, before time.Time, candidates []string) ([]string, error) {
	r, ok := s.repo.(exposureRepo)
	if !ok {
		return nil, fmt.Errorf("StaleExposureSources: repository does not support exposure retraction")
	}
	ids, err := r.StaleExposureSources(ctx, before, candidates)
	if err != nil {
		return nil, fmt.Errorf("StaleExposureSources: %w", err)
	}
	return ids, nil
}

// RetractExposure removes internet exposure edges written before the cutoff
// for assets observed without public access. Edges otherwise only age out of
// the freshness window, which would keep a withdrawn exposure seeding reach
// for up to 48 hours.
func (s *Service) RetractExposure(ctx context.Context, ids []string, before time.Time) error {
	r, ok := s.repo.(exposureRepo)
	if !ok {
		return fmt.Errorf("RetractExposure: repository does not support exposure retraction")
	}
	if len(ids) == 0 {
		return nil
	}
	if err := s.markedDelete(ctx, func() error { return r.RetractExposure(ctx, ids, before) }); err != nil {
		return fmt.Errorf("RetractExposure: %w", err)
	}
	return nil
}
