package finding

import (
	"context"
	"fmt"
)

// OpenPrivescCounts returns how many open ciem_privesc findings each resource
// carries; a resource with none is absent. A failed read is an error, never
// an empty map.
func (s *Service) OpenPrivescCounts(ctx context.Context, resourceIDs []string) (map[string]int, error) {
	if len(resourceIDs) == 0 {
		return map[string]int{}, nil
	}
	out, err := s.repo.OpenPrivescCounts(ctx, resourceIDs)
	if err != nil {
		return nil, fmt.Errorf("OpenPrivescCounts: %w", err)
	}
	return out, nil
}

// KnownExploited returns the ids among ids whose stored enrichment carries
// the known_exploited flag. A failed read is an error, never "not flagged".
func (s *Service) KnownExploited(ctx context.Context, ids []string) (map[string]bool, error) {
	if len(ids) == 0 {
		return map[string]bool{}, nil
	}
	out, err := s.repo.KnownExploited(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("KnownExploited: %w", err)
	}
	return out, nil
}

// OpenByChecks lists, per check, the open findings of source whose latest row
// carries it, with only metadataKeys of their metadata and their score band.
// Every check asked for has an entry; a capped one is Truncated. A failed
// read is an error, never an empty listing.
func (s *Service) OpenByChecks(ctx context.Context, source string, checkIDs, metadataKeys []string) (map[string]CheckListing, error) {
	if len(checkIDs) == 0 {
		return map[string]CheckListing{}, nil
	}
	out, err := s.repo.OpenByChecks(ctx, source, checkIDs, metadataKeys)
	if err != nil {
		return nil, fmt.Errorf("OpenByChecks: %w", err)
	}
	return out, nil
}

// ResolutionStates reports whether each stored id's latest row is resolved;
// a missing id is absent (deleted). A failed read is an error, never "open".
func (s *Service) ResolutionStates(ctx context.Context, ids []string) (map[string]bool, error) {
	if len(ids) == 0 {
		return map[string]bool{}, nil
	}
	out, err := s.repo.ResolutionStates(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ResolutionStates: %w", err)
	}
	return out, nil
}
