package enrich

import (
	"context"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ExposureTierReader reads a resource's internet-exposure tier by the rule the
// finding detail's public-access pills use (respond's context pack reads the
// same rule). It is given the asset row enrichment already holds (the
// finding's seed), so the tier costs no second asset read. asset.Service
// implements it.
type ExposureTierReader interface {
	ExposureAssess(ctx context.Context, a asset.Asset) (string, asset.ExposureUnknown, error)
}

// exposureMemo is one finding's public-access verdict: read at most once,
// on first use, by whichever of the exposure factor, the reach factor and the
// routine reason asks first, and shared by the rest. It holds the seed row
// the read is given. It lives for one finding's prepare; the tier read under
// it is shared within the page (pageRead), never across sweeps.
type exposureMemo struct {
	seed  asset.Asset
	once  sync.Once
	value string
}

type exposureMemoKey struct{}

// withExposureMemo starts the finding's memo over its seed row. A seed that
// was not read (seedKnown false) leaves the tier unread.
func withExposureMemo(ctx context.Context, seed asset.Asset, seedKnown bool) context.Context {
	m := &exposureMemo{}
	if seedKnown {
		m.seed = seed
	}
	return context.WithValue(ctx, exposureMemoKey{}, m)
}

type tierRead struct {
	tier string
	why  asset.ExposureUnknown
}

// publicAccess is asset.PublicAccessOf for the finding's resource: its own
// check's observation (isExposure) weighed against the resource's exposure
// tier. A nil reader, no seed row, a failed read or an unknown tier is an
// unread tier, which leaves the check's own observation standing and adds
// none. Under a memo the tier is read once per finding.
func publicAccess(ctx context.Context, r ExposureTierReader, f finding.Finding) string {
	m, _ := ctx.Value(exposureMemoKey{}).(*exposureMemo)
	if m == nil || r == nil {
		return asset.PublicAccessOf(isExposure(f), "", false)
	}
	m.once.Do(func() {
		tier, known := "", false
		if f.ResourceID != "" && m.seed.ID == f.ResourceID {
			got, err := pageRead(ctx, r, "exposure_assess", f.ResourceID, nil, func() (tierRead, error) {
				t, why, err := r.ExposureAssess(ctx, m.seed)
				return tierRead{t, why}, err
			})
			tier, known = got.tier, err == nil && got.why == ""
		}
		m.value = asset.PublicAccessOf(isExposure(f), tier, known)
	})
	return m.value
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
