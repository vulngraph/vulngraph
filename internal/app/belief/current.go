package belief

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Findings reads the finding a belief is about, for its lifecycle.
// finding.Service implements it.
type Findings interface {
	Get(ctx context.Context, id string) (finding.Finding, error)
}

// WithFindings wires the finding read Current uses to say whether the finding
// a belief is about is still open.
func (s *Service) WithFindings(f Findings) *Service { s.findings = f; return s }

// The states of the finding a belief is about, as Current reads it.
const (
	FindingOpen     = "open"
	FindingResolved = "resolved"
	// FindingStateUnknown: the finding could not be read (the read failed, it
	// is no longer stored, or no reader is wired). It is never read as open.
	FindingStateUnknown = "unknown"
)

// Current is a finding's belief with the finding's lifecycle beside it. A
// belief is formed while a finding is open and is not rewritten when it
// resolves, so on a resolved finding it describes the finding as it was:
// Superseded says so, and its evidence ("active path") is no current claim.
type Current struct {
	Belief
	FindingState     string
	ResolvedAt       time.Time
	ResolutionReason string
}

// Superseded reports a belief about a finding that has resolved since.
func (c Current) Superseded() bool { return c.FindingState == FindingResolved }

// Current returns the finding's belief and whether the finding is still open.
// A failed finding read leaves the state unknown rather than failing the read
// of a belief that was found.
func (s *Service) Current(ctx context.Context, findingID string) (Current, error) {
	b, err := s.store.GetByFinding(ctx, findingID)
	if err != nil {
		return Current{}, fmt.Errorf("Current: %w", err)
	}
	c := Current{Belief: b, FindingState: FindingStateUnknown}
	if s.findings == nil {
		return c, nil
	}
	f, err := s.findings.Get(ctx, findingID)
	switch {
	case errors.Is(err, finding.ErrNotFound):
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", findingID).
			Msg("belief: finding unreadable — its state reads unknown beside the belief")
	case f.Resolved():
		c.FindingState, c.ResolvedAt, c.ResolutionReason = FindingResolved, f.ResolvedAt, string(f.ResolutionReason)
	default:
		c.FindingState = FindingOpen
	}
	return c, nil
}
