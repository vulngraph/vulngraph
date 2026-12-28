package supersede

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// Repo stores supersessions and the new ids that have no predecessor.
type Repo interface {
	Record(ctx context.Context, p Pair, oldFirstSeen time.Time) error
	RecordedByNew(ctx context.Context, newIDs []string) ([]Recorded, error)
	RecordedByOld(ctx context.Context, oldIDs []string) ([]Pair, error)
	MarkChecked(ctx context.Context, newIDs []string) error
	Checked(ctx context.Context, newIDs []string) (map[string]bool, error)
	Links(ctx context.Context, id string) (Links, error)
}

// Carrier copies one domain's rows for a re-keyed finding from oldID to
// newID, idempotently: a row newID already has is kept, a second run copies
// nothing. Each owning domain's repo implements it (CarryFrom).
type Carrier interface {
	CarryFrom(ctx context.Context, oldID, newID string) (int64, error)
}

// NamedCarrier is a Carrier and the name its counts are logged under.
type NamedCarrier struct {
	Name    string
	Carrier Carrier
}

type Service struct {
	repo     Repo
	carriers []NamedCarrier
}

func NewService(r Repo, carriers ...NamedCarrier) *Service {
	return &Service{repo: r, carriers: carriers}
}

// Lookup splits the pairs into those still to carry (not recorded, and the
// new id not marked as having no predecessor) and, for the recorded ones,
// the old finding's first detection by new id, which a producer seeds the
// new finding's age from.
func (s *Service) Lookup(ctx context.Context, pairs []Pair) (pending []Pair, firstSeen map[string]time.Time, err error) {
	firstSeen = map[string]time.Time{}
	if len(pairs) == 0 {
		return nil, firstSeen, nil
	}
	newIDs := uniqueNew(pairs)
	recorded, err := s.repo.RecordedByNew(ctx, newIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("Lookup: %w", err)
	}
	checked, err := s.repo.Checked(ctx, newIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("Lookup: %w", err)
	}
	done := make(map[Pair]bool, len(recorded))
	for _, r := range recorded {
		done[r.Pair] = true
		if at, ok := firstSeen[r.NewID]; !ok || r.OldFirstSeen.Before(at) {
			firstSeen[r.NewID] = r.OldFirstSeen
		}
	}
	for _, p := range pairs {
		if !done[p] && !checked[p.NewID] {
			pending = append(pending, p)
		}
	}
	return pending, firstSeen, nil
}

// MarkNoPredecessor records that the new ids' predecessors were looked for
// and never existed.
func (s *Service) MarkNoPredecessor(ctx context.Context, newIDs []string) error {
	if len(newIDs) == 0 {
		return nil
	}
	if err := s.repo.MarkChecked(ctx, newIDs); err != nil {
		return fmt.Errorf("MarkNoPredecessor: %w", err)
	}
	return nil
}

// Carry runs every carrier for each pair, then records the pair with the old
// finding's first detection (oldFirstSeen, by old id). A pair any carrier
// failed on is not recorded and is returned as a failure; the other pairs
// carry on, so one bad pair never holds up the rest.
func (s *Service) Carry(ctx context.Context, pairs []Pair, oldFirstSeen map[string]time.Time) (Carried, []Failure) {
	out := Carried{Rows: map[string]int64{}}
	var failed []Failure
	for _, p := range pairs {
		if !p.valid() {
			failed = append(failed, Failure{Pair: p, Err: fmt.Errorf("Carry: %w: %q -> %q", ErrInvalidPair, p.OldID, p.NewID)})
			continue
		}
		rows, err := s.carry(ctx, p, oldFirstSeen[p.OldID])
		if err != nil {
			failed = append(failed, Failure{Pair: p, Err: err})
			continue
		}
		out.Pairs++
		for k, n := range rows {
			out.Rows[k] += n
		}
	}
	return out, failed
}

func (s *Service) carry(ctx context.Context, p Pair, firstSeen time.Time) (map[string]int64, error) {
	rows := map[string]int64{}
	for _, c := range s.carriers {
		n, err := c.Carrier.CarryFrom(ctx, p.OldID, p.NewID)
		if err != nil {
			return nil, fmt.Errorf("Carry: %s: %w", c.Name, err)
		}
		rows[c.Name] = n
	}
	if err := s.repo.Record(ctx, p, firstSeen); err != nil {
		return nil, fmt.Errorf("Carry: %w", err)
	}
	return rows, nil
}

// Recorded reports which of the pairs are recorded (carried in full).
func (s *Service) Recorded(ctx context.Context, pairs []Pair) (map[Pair]bool, error) {
	out := map[Pair]bool{}
	if len(pairs) == 0 {
		return out, nil
	}
	rows, err := s.repo.RecordedByNew(ctx, uniqueNew(pairs))
	if err != nil {
		return nil, fmt.Errorf("Recorded: %w", err)
	}
	for _, r := range rows {
		out[r.Pair] = true
	}
	return out, nil
}

// SupersededOf returns, of the given finding ids, those a recorded pair
// supersedes.
func (s *Service) SupersededOf(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.repo.RecordedByOld(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("SupersededOf: %w", err)
	}
	for _, p := range rows {
		out[p.OldID] = true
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

func uniqueNew(pairs []Pair) []string {
	ids := make([]string, 0, len(pairs))
	for _, p := range pairs {
		ids = append(ids, p.NewID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
