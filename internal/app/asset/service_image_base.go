package asset

import (
	"context"
	"fmt"
)

// RecordImageBases stores the base identity the image-vuln sweep read off
// scanned container images.
func (s *Service) RecordImageBases(ctx context.Context, bases []ImageBase) error {
	if err := s.repo.UpsertImageBases(ctx, bases); err != nil {
		return fmt.Errorf("RecordImageBases: %w", err)
	}
	return nil
}

// ImageBases returns every recorded container image base identity.
func (s *Service) ImageBases(ctx context.Context) ([]ImageBase, error) {
	out, err := s.repo.ImageBases(ctx)
	if err != nil {
		return nil, fmt.Errorf("ImageBases: %w", err)
	}
	return out, nil
}
