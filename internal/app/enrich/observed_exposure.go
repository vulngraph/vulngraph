package enrich

import (
	"context"
	"slices"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
	seed asset.Asset
	once sync.Once
	tier string
	why  asset.ExposureUnknown // "" when tier is an answer
	read bool                  // the tier was read without error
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
	m := exposureTierOf(ctx, r, f.ResourceID)
	return asset.PublicAccessOf(isExposure(f), m.tier, m.read && m.why == "")
}

// exposureTierOf is the exposure read of the finding's resource, made once per
// finding under its memo. Without a memo, a reader or the seed row for
// resourceID it is unread (read false).
func exposureTierOf(ctx context.Context, r ExposureTierReader, resourceID string) *exposureMemo {
	m, _ := ctx.Value(exposureMemoKey{}).(*exposureMemo)
	if m == nil || r == nil || resourceID == "" || m.seed.ID != resourceID {
		return &exposureMemo{}
	}
	m.once.Do(func() {
		got, err := pageRead(ctx, r, "exposure_assess", resourceID, nil, func() (tierRead, error) {
			t, why, err := r.ExposureAssess(ctx, m.seed)
			return tierRead{t, why}, err
		})
		m.tier, m.why, m.read = got.tier, got.why, err == nil
	})
	return m
}

// exposureGatedReach reports a resource definitively unreachable (reachNone)
// only when the resource's own exposure read agrees: a known none (a sweep
// evaluated the current row and found no exposure), or a type the exposure
// rules do not evaluate, whose reach the engine alone measures. A rule that
// feeds exposure (graphschema.ExposureInputTypes: a security group, a
// firewall) is neither: what it opens is reached through its members, so a
// walk that reaches the group itself by no path, as for a group with no
// members, says nothing about what it would expose, and stays unknown. The engine's
// answer can be older than the row (rewritten after the last sweep), and the
// finding page then says the exposure is unknown; a penalty or a contained
// class resting on it would make two findings on one resource disagree by
// when each was enriched. Anything else unread is unknown, never none. Every
// other answer passes through.
type exposureGatedReach struct {
	reach    ReachProvider
	exposure ExposureTierReader
}

func (g exposureGatedReach) InternetHops(ctx context.Context, resourceID string) (int, bool, error) {
	hops, ok, err := g.reach.InternetHops(ctx, resourceID)
	if err != nil || !ok || hops != reachNone {
		return hops, ok, err
	}
	m := exposureTierOf(ctx, g.exposure, resourceID)
	if !confirmsUnreachable(m.tier, m.why, m.read) || slices.Contains(graphschema.ExposureInputTypes, m.seed.Type) {
		return 0, false, nil
	}
	return hops, true, nil
}

// confirmsUnreachable reports whether an exposure read agrees with a walk that
// found no internet path: a known none, or a type the exposure rules do not
// evaluate, whose reach the walk alone measures. An unread tier, or any other
// unknown, does not.
func confirmsUnreachable(tier string, why asset.ExposureUnknown, read bool) bool {
	if !read {
		return false
	}
	return why == "" && tier == asset.PublicAccessNone || why == asset.ExposureUnknownNotEvaluated
}

// gateReachNone wraps reach in exposureGatedReach; nil stays nil.
func gateReachNone(reach ReachProvider, exposure ExposureTierReader) ReachProvider {
	if reach == nil {
		return nil
	}
	return exposureGatedReach{reach: reach, exposure: exposure}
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
