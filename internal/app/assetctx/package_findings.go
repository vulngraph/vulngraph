package assetctx

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// PackageFindings rolls the findings on an asset's packages up to the asset.
// finding.PackageRollupService implements it.
type PackageFindings interface {
	OnPackagesOf(ctx context.Context, assetID string, accountIn []string, top int) (finding.PackageRollup, error)
}

// WithPackageFindings wires the rollup of the findings on an image's or VM's
// packages. Without it package_findings_known is false for those assets.
func (s *Service) WithPackageFindings(p PackageFindings) *Service {
	s.packageFindings = p
	return s
}

// PackageFindingsView is the package_findings block: the rollup's wire shape
// plus a known flag, so a failed read is never a rollup with no findings.
type PackageFindingsView struct {
	Known  bool   `json:"known"`
	Reason string `json:"reason,omitempty"`
	*finding.PackageRollupResponse
}

// StandingKnownTop reports that every listed finding carries its suppression
// standing, so top_suppressed_count is a measurement.
func (v PackageFindingsView) StandingKnownTop() bool {
	if v.PackageRollupResponse == nil {
		return false
	}
	for _, f := range v.Top {
		if !f.SuppressionKnown {
			return false
		}
	}
	return true
}

// ViewPackageFindings reads the rollup for the block of get_asset_context and
// the investigation bundle. ok is false when the read failed or is not wired.
func ViewPackageFindings(ctx context.Context, p PackageFindings, a asset.Asset) (v PackageFindingsView, rollup finding.PackageRollup, ok bool) {
	if p == nil {
		return PackageFindingsView{Reason: "the findings on this asset's packages are not wired"}, rollup, false
	}
	var accountIn []string
	if scope, scoped := estatescope.From(ctx); scoped {
		accountIn = scope.Accounts()
		if len(accountIn) == 0 {
			return PackageFindingsView{Reason: "this credential is limited to no accounts"}, rollup, false
		}
	}
	rollup, err := p.OnPackagesOf(ctx, a.ID, accountIn, finding.DefaultRollupTop)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: package findings unavailable")
		return PackageFindingsView{Reason: "the findings on this asset's packages could not be read"}, rollup, false
	}
	resp := finding.ToPackageRollupResponse(rollup)
	return PackageFindingsView{Known: true, PackageRollupResponse: &resp}, rollup, true
}

// hostOverlapNote says how a host's package findings relate to its own, as
// the asset page's HOST_OVERLAP_NOTE does.
const hostOverlapNote = "these overlap the host's own findings: each host vulnerability finding (vm_vuln) is one of these advisories " +
	"placed on the host or its fleet, so the two counts are not added"

// addPackageFindings sets the package_findings block for an image or VM and
// returns the summary clause. Findings are keyed to the shared package asset.
// An image's own findings never include them; a host's vm_vuln findings are
// derived from them, so a host's block says the two overlap.
func (s *Service) addPackageFindings(ctx context.Context, out map[string]any, a asset.Asset) string {
	v, r, ok := ViewPackageFindings(ctx, s.packageFindings, a)
	out["package_findings"] = v
	if !ok {
		return "findings on its packages not measured"
	}
	if r.Unmeasured() {
		return "findings on its packages not measured (" + strings.Join(boundPhrases(r), "; ") + ")"
	}
	atLeast := ""
	if r.AtLeast() {
		atLeast = "at least "
	}
	kev := fmt.Sprintf("%d KEV", r.KEV)
	if !r.KEVKnown {
		kev = "KEV not checked"
	}
	clause := fmt.Sprintf("%s%d findings on its packages (%s", atLeast, r.Total, kev)
	if n := v.TopSuppressedCount; v.StandingKnownTop() && n > 0 {
		clause += fmt.Sprintf(", %d of the top %d suppressed", n, len(r.Top))
	}
	clause += ")"
	if asset.IsPackageHost(a.Type) && r.Total > 0 {
		clause += "; " + hostOverlapNote
	}
	return clause
}

// boundPhrases says in words why a rollup's counts are only a lower bound.
func boundPhrases(r finding.PackageRollup) []string {
	words := map[string]string{
		finding.BoundPackagesTruncated: "its package list was cut short",
		finding.BoundInventoryUnknown:  "no complete package inventory is recorded",
		finding.BoundCVENotMatchable:   cveGapPhrase(r.CVEGap),
		finding.BoundCoverageGap:       "some of its packages were not matched or inventoried",
	}
	var out []string
	for _, b := range r.LowerBounds() {
		out = append(out, words[b])
	}
	return out
}

// cveGapPhrases name each package_cve_gap: the gaps call for different fixes
// (collect source package names, upgrade the OS, enable a feed), so one
// sentence for all of them pointed the operator at the wrong one. Mirrors
// CVE_GAP_WORDS in frontend/src/lib/locations.ts.
var cveGapPhrases = map[string]string{
	asset.CVEGapNoSourceNames:          "its inventory lists binary package names only, and the advisory feed is keyed by source package",
	asset.CVEGapEOLDistro:              "its OS release is past end of life, so no further advisories are published",
	asset.CVEGapNoAdvisorySource:       "its OS has no advisory feed that matches its packages",
	asset.CVEGapUnknownRelease:         "its OS release could not be read, so no advisory set applies",
	asset.CVEGapAdvisorySourceDisabled: "the advisory feed for its OS is switched off in this deployment",
	asset.CVEGapPackageDBUnread:        "its OS package database could not be read in full",
	asset.CVEGapScanIncomplete:         "the scan stopped before reading every layer",
}

// cveGapPhrase says why a VM's packages cannot all be matched; a gap with no
// recorded reason says only that.
func cveGapPhrase(gap string) string {
	if p, ok := cveGapPhrases[gap]; ok {
		return p
	}
	return "its packages cannot all be matched against an advisory feed"
}
