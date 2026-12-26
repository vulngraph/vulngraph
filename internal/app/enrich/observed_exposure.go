package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ExposureTierReader reads a resource's internet-exposure tier by the rule the
// finding detail's public-access pills use (respond's context pack reads the
// same method). asset.Service implements it.
type ExposureTierReader interface {
	ExposureAssessByID(ctx context.Context, id string) (string, asset.ExposureUnknown, error)
}

// publicAccess is asset.PublicAccessOf for the finding's resource: its own
// check's observation (isExposure) weighed against the resource's exposure
// tier. A nil reader, a failed read or an unknown tier is an unread tier,
// which leaves the check's own observation standing and adds none.
func publicAccess(ctx context.Context, r ExposureTierReader, f finding.Finding) string {
	tier, known := "", false
	if r != nil && f.ResourceID != "" {
		t, why, err := r.ExposureAssessByID(ctx, f.ResourceID)
		tier, known = t, err == nil && why == ""
	}
	return asset.PublicAccessOf(isExposure(f), tier, known)
}

// ObservedExposureNoExploitEvidence and PossibleExposureNoExploitEvidence are
// the routine reasons for a finding with observed or possible public access
// and no exploitability evidence (finding.MustFixReasonPublicAccess*).
const (
	ObservedExposureNoExploitEvidence = finding.MustFixReasonPublicAccessObserved
	PossibleExposureNoExploitEvidence = finding.MustFixReasonPublicAccessPossible
)

// observedExposureReason swaps the routine no-exploitability reason for the
// one naming the resource's public access, observed or possible. Every other
// class and reason passes through.
func observedExposureReason(ctx context.Context, r ExposureTierReader, f finding.Finding, class, reason string) string {
	if class != MustFixRoutine || reason != NoExploitabilityEvidence {
		return reason
	}
	switch publicAccess(ctx, r, f) {
	case asset.PublicAccessObserved:
		return ObservedExposureNoExploitEvidence
	case asset.PublicAccessPossibly:
		return PossibleExposureNoExploitEvidence
	}
	return reason
}

// observedExposureDetail is the direct-exposure reach factor's detail when
// public access was observed, so the factor does not call observed evidence a
// modeled path.
const observedExposureDetail = "public access observed (directly internet-facing)"

// The exposure type factor's details, by the public-access verdict: a check
// that saw a public endpoint on a resource the exposure rules grade possible
// is not an observation.
const (
	exposureTypeObservedDetail = "observed public endpoint or grant on the resource"
	exposureTypePossibleDetail = "public endpoint or grant on the resource, graded possible (not confirmed) by the exposure rules"
)
