package belief

import (
	"context"
	"fmt"
	"time"
)

// Store is the persistence seam the service depends on (CHRepo implements it).
type Store interface {
	Upsert(ctx context.Context, bs []Belief) error
	// GetByFinding returns the effective belief (see Effective).
	GetByFinding(ctx context.Context, findingID string) (Belief, error)
	// GetByProvenance returns the finding's current belief of one provenance.
	GetByProvenance(ctx context.Context, findingID, provenance string) (Belief, error)
	// CrystallizationInputs returns every corroboration-survivor adjudicator belief
	// (confirmed, never downgraded by the gate) reduced to its structural signature
	// + verdict — the anti-collapse-safe ground truth the miner crystallizes from.
	CrystallizationInputs(ctx context.Context) ([]CrystallizationInput, error)
	// AdjudicationCandidates returns the eligible finding ids to adjudicate this
	// sweep, least-recently-adjudicated first — the coverage cursor that advances
	// through the backlog instead of re-reading the same score-desc head.
	AdjudicationCandidates(ctx context.Context, minScore uint8, staleBefore time.Time, limit int) ([]string, error)
}

// Service forms and reads grounded beliefs. This slice is deterministic; the
// slice-2 adjudicator will hang off the same service.
type Service struct {
	store    Store
	findings Findings // optional: Current's finding lifecycle (current.go)
	now      func() time.Time
}

// NewService wires the belief store.
func NewService(store Store) *Service { return &Service{store: store, now: time.Now} }

// Form reconciles a grounded belief from the cited inputs, enforces the grounding
// contract, persists it, and returns it.
func (s *Service) Form(ctx context.Context, in SeverityInputs) (Belief, error) {
	bs, err := s.FormBatch(ctx, []SeverityInputs{in})
	if err != nil {
		return Belief{}, fmt.Errorf("Form: %w", err)
	}
	return bs[0], nil
}

// FormBatch reconciles one belief per input and persists them in ONE write. It
// is all or nothing: an ungrounded belief or a failed write returns an error and
// no beliefs, so a caller never treats an unwritten belief as formed.
func (s *Service) FormBatch(ctx context.Context, ins []SeverityInputs) ([]Belief, error) {
	if len(ins) == 0 {
		return nil, nil
	}
	now := s.now()
	bs := make([]Belief, len(ins))
	for i, in := range ins {
		bs[i] = Reconcile(in, now)
		if err := bs[i].Validate(); err != nil {
			return nil, fmt.Errorf("FormBatch: finding %s: %w", in.FindingID, err)
		}
	}
	if err := s.store.Upsert(ctx, bs); err != nil {
		return nil, fmt.Errorf("FormBatch: persist: %w", err)
	}
	return bs, nil
}

// Get returns the current belief for a finding.
func (s *Service) Get(ctx context.Context, findingID string) (Belief, error) {
	return s.store.GetByFinding(ctx, findingID)
}
