package finding

import (
	"context"
	"fmt"
)

// enrichReader is the narrow reads the enrich pipeline makes per page. CHRepo
// implements it; a repo without it answers from the hydrated readers, with
// the same result.
type enrichReader interface {
	OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error)
	KnownExploited(ctx context.Context, ids []string) (map[string]bool, error)
}

// OpenPrivescCounts returns how many open ciem_privesc findings each resource
// carries; a resource with none is absent. A failed read is an error, never
// an empty map.
func (s *Service) OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error) {
	if len(resourceIDs) == 0 {
		return map[string]int{}, nil
	}
	if reader, ok := s.repo.(enrichReader); ok {
		out, err := reader.OpenPrivescCounts(ctx, resourceIDs)
		if err != nil {
			return nil, fmt.Errorf("OpenPrivescCounts: %w", err)
		}
		return out, nil
	}
	rows, err := s.repo.ByResourceIDs(ctx, resourceIDs)
	if err != nil {
		return nil, fmt.Errorf("OpenPrivescCounts: %w", err)
	}
	out := make(map[string]int)
	for _, f := range rows {
		if f.Type == PrivescType && !f.Resolved() {
			out[f.ResourceID]++
		}
	}
	return out, nil
}

// KnownExploited returns the ids among ids whose stored enrichment carries
// the known_exploited flag. A failed read is an error, never "not flagged".
func (s *Service) KnownExploited(ctx context.Context, ids []string) (map[string]bool, error) {
	if len(ids) == 0 {
		return map[string]bool{}, nil
	}
	if reader, ok := s.repo.(enrichReader); ok {
		out, err := reader.KnownExploited(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("KnownExploited: %w", err)
		}
		return out, nil
	}
	rows, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("KnownExploited: %w", err)
	}
	out := make(map[string]bool)
	for _, f := range rows {
		if f.KnownExploited {
			out[f.ID] = true
		}
	}
	return out, nil
}
