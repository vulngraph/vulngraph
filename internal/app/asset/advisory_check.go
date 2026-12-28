package asset

import (
	"context"
	"fmt"
	"strings"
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
	// AdvisoryReleaseUnknown: a distribution package whose release was not
	// read, so no release-scoped advisory set applies (distro.ReleaseUnknown).
	AdvisoryReleaseUnknown = "release_unknown"
	AdvisoryUnknown        = "unknown"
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
	// packages. packages_lower_bound says the repository lists more than were
	// judged (the read stops at its bound), so packages is a floor;
	// not_checked_lower_bound says the same of not_checked.
	Packages             int  `json:"packages,omitempty"`
	NotChecked           int  `json:"not_checked,omitempty"`
	NotCheckedLowerBound bool `json:"not_checked_lower_bound,omitempty"`
	PackagesLowerBound   bool `json:"packages_lower_bound,omitempty"`
}

// ApplyAdvisoryCheck adds advisory_check to a package's or repository's
// single-asset read, shared by GET /api/assets/{id} and get_asset_context.
// Only a checked package has a measured risk: one not yet checked, one with
// no version to match (not_checkable), one OSV does not serve (other_feed) and
// one whose check could not be read all have risk_known false, and so does a
// repository with any such package or whose packages could not be judged.
// Without a reader the field is absent.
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
		Packages: check.Packages, NotChecked: check.NotChecked, NotCheckedLowerBound: check.Truncated && check.NotChecked > 0,
		PackagesLowerBound: check.Truncated}
	if !check.CheckedAt.IsZero() {
		at := check.CheckedAt
		out.CheckedAt = &at
	}
	resp.AdvisoryCheck = out
	if resp.RiskKnown && check.State != AdvisoryChecked {
		resp.RiskKnown = false
		resp.RiskUnknownReason = advisoryRiskReason(a, check)
	}
	return resp
}

// advisoryCheckApplies reports whether an asset type has an advisory-check
// state (AdvisoryCheckReader answers ok for it).
func advisoryCheckApplies(assetType string) bool {
	return assetType == "package" || assetType == "github_repo"
}

// advisoryRiskReason is risk_unknown_reason for an asset whose advisory check
// is not checked.
func advisoryRiskReason(a Asset, check AdvisoryCheck) string {
	if a.Type != "package" {
		if check.NotChecked == 0 && check.Truncated {
			return fmt.Sprintf("the read of this repository's packages stopped at %d, so whether every package was checked against advisories is unknown, and its finding count is not a clean result", check.Packages)
		}
		return "not every package of this repository was checked against advisories, so its finding count is not a clean result"
	}
	if check.State == AdvisoryNotChecked || check.Reason == "" {
		return NotCheckedReason
	}
	return "not checked against advisories: " + check.Reason + ", so its finding count is not a clean result"
}

// SummarizeAdvisoryChecks is a repository's state over its packages' checks
// (checks[i] is pkgs[i]'s): not_checked when any package is not checked (not
// yet, not checkable, or on a feed OSV does not serve; NotChecked counts them
// all, and the reason names the first few), checked only when every package
// is and the read was not truncated, and unknown when the read was truncated
// with every package read checked, or there are none to judge it by.
func SummarizeAdvisoryChecks(pkgs []Asset, checks []AdvisoryCheck, truncated bool) AdvisoryCheck {
	out := AdvisoryCheck{Packages: len(checks), Truncated: truncated}
	var named []string
	for i, c := range checks {
		if c.State == AdvisoryChecked {
			continue
		}
		out.NotChecked++
		if i < len(pkgs) && len(named) < maxUncheckedNamed {
			named = append(named, packageLabel(pkgs[i]))
		}
	}
	switch {
	case out.NotChecked > 0:
		out.State, out.Reason = AdvisoryNotChecked, "some of this repository's packages have not been checked against advisories"+
			uncheckedNames(named, out.NotChecked)+", so its package findings are incomplete"
	case len(checks) > 0 && !truncated:
		out.State = AdvisoryChecked
	case truncated:
		out.State, out.Reason = AdvisoryUnknown, fmt.Sprintf("the %d packages read were all checked against advisories, but the read stopped at that bound, so the rest of this repository's packages were not judged", len(checks))
	default:
		out.State, out.Reason = AdvisoryUnknown, "no package of this repository could be judged checked against advisories"
	}
	return out
}

// maxUncheckedNamed bounds the unchecked packages a repository's reason names.
const maxUncheckedNamed = 5

// packageLabel is a package as a reason names it: name@version, else its id.
func packageLabel(a Asset) string {
	name, version := a.Metadata["package"], a.Metadata["version"]
	if name == "" {
		name = a.Name
	}
	switch {
	case name != "" && version != "":
		return name + "@" + version
	case name != "":
		return name
	}
	return a.ID
}

// uncheckedNames is " (a@1, b@2 and 3 more)" for the named unchecked packages
// of total, or "" when none is named.
func uncheckedNames(named []string, total int) string {
	if len(named) == 0 {
		return ""
	}
	list := strings.Join(named, ", ")
	if rest := total - len(named); rest > 0 {
		list += fmt.Sprintf(" and %d more", rest)
	}
	return " (" + list + ")"
}
