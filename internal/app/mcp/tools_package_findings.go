package mcp

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
)

const packageFindingsDescription = "For a container image or VM, package_findings rolls up the open findings on the packages it runs " +
	"(findings are keyed to the shared package asset, so the asset's own findings never include them): total, by_severity, " +
	"known_exploited_count, max_score and the top findings (package, version, fixed_version, severity, known_exploited). " +
	"known false means NOT READ, never 'no findings'. count_at_least true means a lower bound: the package list was cut short " +
	"(packages_truncated) or is not a complete inventory (inventory_known false), so total 0 is then not 'clean'. " +
	"unscored_count findings are not yet scored and are ignored by max_score. For an account-limited credential only an " +
	"image or VM of its accounts is read."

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
