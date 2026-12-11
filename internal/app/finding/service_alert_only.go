package finding

import (
	"context"
	"fmt"
	"time"
)

// alertOnlyRepo is the storage OpenAlertOnlySince needs; CHRepo implements it.
type alertOnlyRepo interface {
	OpenAlertOnlySince(ctx context.Context, since time.Time, after string, limit int) ([]string, error)
}

// OpenAlertOnlySince returns the ids of the open alert-only findings first
// detected at or after since: one page of at most limit, in id order after
// the cursor after.
func (s *Service) OpenAlertOnlySince(ctx context.Context, since time.Time, after string, limit int) ([]string, error) {
	r, ok := s.repo.(alertOnlyRepo)
	if !ok {
		return nil, fmt.Errorf("OpenAlertOnlySince: alert-only listing unavailable")
	}
	ids, err := r.OpenAlertOnlySince(ctx, since, after, limit)
	if err != nil {
		return nil, fmt.Errorf("OpenAlertOnlySince: %w", err)
	}
	return ids, nil
}
