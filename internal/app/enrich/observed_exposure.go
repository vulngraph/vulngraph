package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ExposureTierReader reads a resource's internet-exposure tier by the rule the
// finding detail's "public access observed" uses (respond's context pack reads
// the same method). asset.Service implements it.
type ExposureTierReader interface {
	ExposureAssessByID(ctx context.Context, id string) (string, asset.ExposureUnknown, error)
}

// publicAccessObserved reports observed (not modeled) public access on the
// finding's resource: its own check established a public endpoint or grant
// (isExposure), or the resource carries a confirmed exposed_to_internet edge.
// A nil reader, a failed read or an unknown tier is not an observation.
func publicAccessObserved(ctx context.Context, r ExposureTierReader, f finding.Finding) bool {
	if isExposure(f) {
		return true
	}
	if r == nil || f.ResourceID == "" {
		return false
	}
	tier, why, err := r.ExposureAssessByID(ctx, f.ResourceID)
	return err == nil && why == "" && tier == asset.PublicAccessConfirmed
}

// ObservedExposureNoExploitEvidence is the routine reason for a finding with
// observed public access and no exploitability evidence. The must-fix lens
// promotes on exploitability, and public access alone is not that, so the class
// stays routine; but the bare "no exploitability evidence" reason would hide that
// the resource is open to the internet now, so this one says both.
const ObservedExposureNoExploitEvidence = "public access observed, but no exploitability evidence (no KEV, no privilege-escalation path), so not promoted; the score carries the exposure"

// observedExposureReason swaps the routine no-exploitability reason for
// ObservedExposureNoExploitEvidence when public access was observed. Every
// other class and reason passes through.
func observedExposureReason(ctx context.Context, r ExposureTierReader, f finding.Finding, class, reason string) string {
	if class != MustFixRoutine || reason != NoExploitabilityEvidence || !publicAccessObserved(ctx, r, f) {
		return reason
	}
	return ObservedExposureNoExploitEvidence
}

// observedExposureDetail is the direct-exposure reach factor's detail when
// public access was observed, so the factor does not call observed evidence a
// modeled path.
const observedExposureDetail = "public access observed (directly internet-facing)"
