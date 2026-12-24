package asset

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// PackageRiskReason is why a container image's own finding rollup is not its
// risk: the vulnerabilities it ships are keyed to the shared package assets,
// so a rollup by the image's id counts none of them.
const PackageRiskReason = "an image's findings are keyed to the packages it ships, not to the image; " +
	"its package findings were not rolled in here, so read them (GET /api/assets/{id}/package-findings)"

// PackageRiskTypes are the asset types whose risk lives on the packages they
// ship rather than on their own findings: a container image. A virtual
// machine is not one: refresh_vm_vuln raises its advisories as findings on
// the host or its fleet, not only on the shared packages.
var PackageRiskTypes = []string{"container_image"}

// RiskHeldByPackages reports whether the type is one of PackageRiskTypes.
func RiskHeldByPackages(assetType string) bool { return slices.Contains(PackageRiskTypes, assetType) }

// PackageRiskReader reads the findings on the packages an asset ships, rolled
// into one AssetRisk with IncludesPackages set. A failed read, or packages
// that could not be judged, is an error: the image's risk is then unmeasured.
type PackageRiskReader interface {
	PackageRisk(ctx context.Context, a Asset) (AssetRisk, error)
}

// FoldPackageRisk adds an image's package findings to its own rollup. Any
// other asset, an unread own rollup, or no reader leaves it as it was, which
// for an image the response marks unmeasured (RiskHeldByPackages); a failed
// package read does the same.
func FoldPackageRisk(ctx context.Context, pr PackageRiskReader, a Asset, own AssetRisk, ownKnown bool) AssetRisk {
	if !ownKnown || pr == nil || !RiskHeldByPackages(a.Type) {
		return own
	}
	pkg, err := pr.PackageRisk(ctx, a)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("image package risk unavailable; image risk unmeasured")
		return own
	}
	out := AssetRisk{Count: own.Count + pkg.Count, MaxScore: own.MaxScore, Band: own.Band, IncludesPackages: true}
	if pkg.MaxScore > own.MaxScore || own.Count == 0 {
		out.MaxScore, out.Band = pkg.MaxScore, pkg.Band
	}
	return out
}
