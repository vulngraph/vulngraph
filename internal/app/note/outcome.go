package note

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// OutcomeVerifyExtension is how far a fixed finding moves a claim's verify_by.
const OutcomeVerifyExtension = 90 * 24 * time.Hour

// AttestedAt is when a person vouched for the claim: the moment they accepted
// an agent's proposal, or declared it themselves. Zero for a proposal nobody
// has accepted.
func (n Note) AttestedAt() time.Time {
	switch {
	case n.Status != StatusConfirmed:
		return time.Time{}
	case !n.ConfirmedAt.IsZero():
		return n.ConfirmedAt
	case n.AuthorKind == AuthorPerson:
		return n.CreatedAt
	}
	return time.Time{}
}

// OutcomeEligible reports whether a fixed finding can corroborate the claim:
// an attested deploys_from or module_source claim on an asset. A proposal, an
// account claim and every other relation never qualify.
func OutcomeEligible(n Note) bool {
	return n.SubjectKind == SubjectAsset && (n.Relation == RelationDeploysFrom || n.Relation == RelationModuleSource) &&
		!n.AttestedAt().IsZero()
}

// OutcomeFixedAt returns when the newest finding on the asset was fixed after
// the claim was attested, and false when none was. A finding that closed because
// its resource went away, was closed by a person or by the provider, or is
// stamped in the future does not count: only a check that ran again against the
// live resource and stopped reporting the problem does, on the claim's own asset.
//
// Limitation: sync cannot tell a fix a person made from one an approved agent
// proposal executed, so both are credited; either way the evidence still has to
// agree with the claim (the caller only asks for a claim whose check is fresh).
func OutcomeFixedAt(n Note, findings []finding.Finding, now time.Time) (time.Time, bool) {
	attested := n.AttestedAt()
	var newest time.Time
	for _, f := range findings {
		if f.ResourceID != n.SubjectID || !f.Resolved() || f.ResolutionReason != finding.ReasonFixed || !f.ResolvedAt.After(attested) || f.ResolvedAt.After(now) {
			continue
		}
		if f.ResolvedAt.After(newest) {
			newest = f.ResolvedAt
		}
	}
	return newest, !newest.IsZero()
}

// RecordOutcome stamps an eligible claim as verified by the outcome at fixedAt
// and moves its verify_by out by OutcomeVerifyExtension, never past its expiry.
// The extension is taken once per outcome: a fix the claim already records, or
// an older one, changes nothing, so a rerun cannot keep extending it. It never
// changes the claim's status, its check, or its use.
func (s *Service) RecordOutcome(ctx context.Context, n Note, fixedAt time.Time) error {
	if !OutcomeEligible(n) || !fixedAt.After(n.VerifiedByOutcomeAt) {
		return nil
	}
	now := s.now()
	base := n.VerifyBy
	if base.Before(now) {
		base = now
	}
	verifyBy := minTime(base.Add(OutcomeVerifyExtension), n.ExpiresAt)
	if err := s.repo.SetOutcomeVerified(ctx, n.ID, fixedAt, verifyBy, now); err != nil {
		return fmt.Errorf("RecordOutcome: %w", err)
	}
	return nil
}
