package supersede

import (
	"context"
	"fmt"
	"slices"
)

// Repo stores supersessions and copies human state along them.
type Repo interface {
	Carry(ctx context.Context, p Pair) (Carried, error)
	Recorded(ctx context.Context, newIDs []string) ([]Pair, error)
	Links(ctx context.Context, id string) (Links, error)
}

type Service struct{ repo Repo }

func NewService(r Repo) *Service { return &Service{repo: r} }

// Carry carries every pair not yet recorded. It stops at the first failure,
// having carried the pairs before it: each pair commits on its own, and the
// next call re-finds the rest because they are still unrecorded.
func (s *Service) Carry(ctx context.Context, pairs []Pair) (Carried, error) {
	var total Carried
	for _, p := range pairs {
		if !p.valid() {
			return total, fmt.Errorf("Carry: %w: %q -> %q", ErrInvalidPair, p.OldID, p.NewID)
		}
		got, err := s.repo.Carry(ctx, p)
		if err != nil {
			return total, fmt.Errorf("Carry: %w", err)
		}
		total.add(got)
	}
	return total, nil
}

// Unrecorded drops the pairs already recorded, so a caller re-observing a
// carried finding reads nothing else.
func (s *Service) Unrecorded(ctx context.Context, pairs []Pair) ([]Pair, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	newIDs := make([]string, 0, len(pairs))
	for _, p := range pairs {
		newIDs = append(newIDs, p.NewID)
	}
	slices.Sort(newIDs)
	recorded, err := s.repo.Recorded(ctx, slices.Compact(newIDs))
	if err != nil {
		return nil, fmt.Errorf("Unrecorded: %w", err)
	}
	done := make(map[Pair]bool, len(recorded))
	for _, p := range recorded {
		done[p] = true
	}
	var out []Pair
	for _, p := range pairs {
		if !done[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// Links is where a finding went (superseded_by) and what it replaced
// (supersedes).
func (s *Service) Links(ctx context.Context, id string) (Links, error) {
	l, err := s.repo.Links(ctx, id)
	if err != nil {
		return Links{}, fmt.Errorf("Links: %w", err)
	}
	return l, nil
}
