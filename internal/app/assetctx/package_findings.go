package assetctx

import (
	"context"
	"fmt"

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

// addPackageFindings sets the package_findings block for an image or VM and
// returns the summary clause. Findings are keyed to the shared package asset,
// so the asset's own findings never include them.
func (s *Service) addPackageFindings(ctx context.Context, out map[string]any, a asset.Asset) string {
	v, r, ok := ViewPackageFindings(ctx, s.packageFindings, a)
	out["package_findings"] = v
	if !ok {
		return "findings on its packages not measured"
	}
	if r.Total == 0 && !r.InventoryKnown {
		return "no package inventory is recorded for it, so findings on its packages are not measured"
	}
	atLeast := ""
	if r.AtLeast() {
		atLeast = "at least "
	}
	return fmt.Sprintf("%s%d findings on its packages (%d KEV)", atLeast, r.Total, r.KEV)
}
