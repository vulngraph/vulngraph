package asset

import (
	"context"
	"fmt"
)

// DNSTargetHolders returns the inventory resources that hold, or once held,
// a value of q (see DNSTargetHolder). An empty query reads nothing.
func (s *Service) DNSTargetHolders(ctx context.Context, q DNSTargetQuery) ([]DNSTargetHolder, error) {
	if q.Empty() {
		return nil, nil
	}
	out, err := s.repo.DNSTargetHolders(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("DNSTargetHolders: %w", err)
	}
	return out, nil
}
