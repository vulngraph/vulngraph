package asset

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Whether a package has been checked against advisories. A package the
// advisory match has not reached yet has no findings because nothing looked,
// so its finding_count of 0 is not a clean result.
const (
	AdvisoryChecked    = "checked"
	AdvisoryNotChecked = "not_checked"
	// AdvisoryNotCheckable: no version an advisory can be matched against
	// (an SBOM's 0.0.0 placeholder for an unpinned dependency).
	AdvisoryNotCheckable = "not_checkable"
	// AdvisoryOtherFeed: an ecosystem the OSV match does not serve; the distro
	// advisory feeds match it, or nothing does.
	AdvisoryOtherFeed = "other_feed"
	AdvisoryUnknown   = "unknown"
)

// NotCheckedReason is risk_unknown_reason on a package not yet checked.
const NotCheckedReason = "not yet checked against advisories: the advisory match has not reached this package, so its finding count is not a clean result"

// AdvisoryCheck is a package's advisory-check state, or a repository's over
// the packages its SBOM lists (Packages, NotChecked).
type AdvisoryCheck struct {
	State     string
	CheckedAt time.Time
	Reason    string
	// Packages and NotChecked count a repository's packages; Truncated says
	// Packages stopped at the read's bound, so NotChecked is a floor.
	Packages, NotChecked int
	Truncated            bool
}

// AdvisoryCheckReader reads a package's or a repository's advisory-check
// state. ok is false for an asset it does not apply to. A failed read is an
// error, never "checked".
type AdvisoryCheckReader interface {
	AdvisoryCheck(ctx context.Context, a Asset) (check AdvisoryCheck, ok bool, err error)
}

// AdvisoryCheckResponse is advisory_check on the single-asset read.
type AdvisoryCheckResponse struct {
	State     string     `json:"state"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	// Packages and NotChecked are a github_repo's counts over its SBOM
	// packages; not_checked_lower_bound marks a floor.
	Packages             int  `json:"packages,omitempty"`
	NotChecked           int  `json:"not_checked,omitempty"`
	NotCheckedLowerBound bool `json:"not_checked_lower_bound,omitempty"`
}

// ApplyAdvisoryCheck adds advisory_check to a package's or repository's
// single-asset read, shared by GET /api/assets/{id} and get_asset_context. A
// package not yet checked has an unmeasured risk (risk_known false), as does
// one whose check could not be read; without a reader the field is absent.
func ApplyAdvisoryCheck(ctx context.Context, r AdvisoryCheckReader, a Asset, resp AssetResponse) AssetResponse {
	if r == nil {
		return resp
	}
	check, ok, err := r.AdvisoryCheck(ctx, a)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("advisory check state unreadable; reported unknown")
		check, ok = AdvisoryCheck{State: AdvisoryUnknown, Reason: "whether this package was checked against advisories could not be read"}, true
	}
	if !ok {
		return resp
	}
	out := &AdvisoryCheckResponse{State: check.State, Reason: check.Reason,
		Packages: check.Packages, NotChecked: check.NotChecked, NotCheckedLowerBound: check.Truncated && check.NotChecked > 0}
	if !check.CheckedAt.IsZero() {
		at := check.CheckedAt
		out.CheckedAt = &at
	}
	resp.AdvisoryCheck = out
	if a.Type == "package" && resp.RiskKnown && (check.State == AdvisoryNotChecked || check.State == AdvisoryUnknown) {
		resp.RiskKnown, resp.RiskUnknownReason = false, NotCheckedReason
	}
	return resp
}

// SummarizeAdvisoryChecks is a repository's state over its packages' checks:
// not_checked when any package is, checked when every checkable one is, and
// unknown when there are none to judge it by.
func SummarizeAdvisoryChecks(checks []AdvisoryCheck, truncated bool) AdvisoryCheck {
	out := AdvisoryCheck{Packages: len(checks), Truncated: truncated}
	checked := 0
	for _, c := range checks {
		switch c.State {
		case AdvisoryNotChecked:
			out.NotChecked++
		case AdvisoryChecked:
			checked++
		}
	}
	switch {
	case out.NotChecked > 0:
		out.State, out.Reason = AdvisoryNotChecked, "some of this repository's packages have not been checked against advisories yet, so its package findings are incomplete"
	case checked > 0 && !truncated:
		out.State = AdvisoryChecked
	default:
		out.State, out.Reason = AdvisoryUnknown, "no package of this repository could be judged checked against advisories"
	}
	return out
}
