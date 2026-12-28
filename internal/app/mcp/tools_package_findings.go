package mcp

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
)

const packageFindingsDescription = "For a container image or VM, package_findings rolls up the open findings on the packages it runs " +
	"(findings are keyed to the shared package asset: an image's own findings never include them, while a VM's own vm_vuln findings are these same advisories placed on the host or its fleet, so on a VM the two counts overlap and are never added): total, by_severity, " +
	"known_exploited_count, max_score and the top findings (package, version, fixed_version, severity, known_exploited). " +
	"known false means NOT READ, never 'no findings'. count_at_least true means a lower bound, and lower_bound_reasons says why: " +
	"packages_truncated (the package list was cut short), inventory_unknown (not a complete inventory), cve_not_matchable " +
	"(a VM whose packages cannot all be matched; cve_gap says why: no_source_package_names, eol_distro, no_advisory_source, unknown_release, advisory_source_disabled, package_db_unread or scan_incomplete) or coverage_gap (an image with an open coverage finding: some packages were " +
	"not matched or inventoried). A total of 0 with any reason is UNMEASURED, not clean. " +
	"unscored_count findings have missing or stale scores, so max_score is not a complete current maximum; a top row with score_known false has no current score " +
	"because enrichment is stale or has not run. kev_known false means the KEV flags' coverage is unknown " +
	"(kev_unknown_reason: kev_feed_disabled, kev_catalog_not_fetched, kev_state_unread, kev_state_not_wired or kev_coverage_unmeasured): known_exploited_count " +
	"and every known_exploited are then NOT CHECKED, never 'none known exploited'. Totals include suppressed findings; each top " +
	"row carries is_suppressed and exception_expired, valid only when its suppression_known is true, and top_suppressed_count " +
	"counts them only when suppressed_known is true. For an " +
	"account-limited credential only an image or VM of its accounts is read."

// WithPackageFindings sets the source of the package_findings block on
// get_asset_context. Without it the block says it was not read.
func (h *Handler) WithPackageFindings(p assetctx.PackageFindings) *Handler {
	h.packageFindings = p
	return h
}

// addPackageFindings puts the package_findings block on a get_asset_context
// response for a container image or VM.
func (h *Handler) addPackageFindings(ctx context.Context, out map[string]any, a asset.Asset) {
	if !asset.HasPackageList(a.Type) {
		return
	}
	v, _, _ := assetctx.ViewPackageFindings(ctx, h.packageFindings, a)
	out["package_findings"] = v
}
