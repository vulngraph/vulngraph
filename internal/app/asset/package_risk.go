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

// RiskUnmeasured reports that r is not a's risk: an image's own rollup, with
// its package findings not rolled in, or a rollup whose findings are all
// unscored (AssetRisk.Unmeasured).
func RiskUnmeasured(a Asset, r AssetRisk) bool { return RiskUnmeasuredReason(a, r) != "" }

// RiskUnmeasuredReason says why r is not a's risk (PackageRiskReason or
// UnscoredRiskReason), or "" when it is.
func RiskUnmeasuredReason(a Asset, r AssetRisk) string {
	switch {
	case RiskHeldByPackages(a.Type) && !r.IncludesPackages:
		return PackageRiskReason
	case r.Unmeasured():
		return UnscoredRiskReason
	}
	return ""
}

// RankScore is the key a risk-ranked list of reachable assets sorts by,
// highest first. An image whose package findings were not rolled in sorts
// above every score: its packages may carry anything up to a KEV. An asset
// whose findings are all unscored sorts after every measured non-zero score,
// so a capped list keeps the scored KEV host, and above a measured clean one,
// since its unscored findings are not "no risk".
func RankScore(a Asset, r AssetRisk) int {
	switch RiskUnmeasuredReason(a, r) {
	case PackageRiskReason:
		return 2*100 + 2
	case UnscoredRiskReason:
		return 1
	}
	return 2 * int(r.MaxScore)
}

// PackageRiskReader reads the findings on the packages an asset ships, rolled
// into one AssetRisk with IncludesPackages set. A failed read, or packages
// that could not be judged, is an error: the image's risk is then unmeasured.
type PackageRiskReader interface {
	PackageRisk(ctx context.Context, a Asset) (AssetRisk, error)
}

// WithOwnFindings gives a container image's single-asset read its own open
// findings (own, the rollup before FoldPackageRisk) beside the risk that
// rolls in its packages, as own_finding_count: the count the Assets list
// shows and ranks the image by, so the list and the page state the same
// number. An unread own rollup, or any other type, leaves resp as it was.
func WithOwnFindings(resp AssetResponse, a Asset, own AssetRisk, ownKnown bool) AssetResponse {
	if ownKnown && RiskHeldByPackages(a.Type) && resp.OwnFindingCount == nil {
		n := own.Count
		resp.OwnFindingCount = &n
	}
	return resp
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
	out := AssetRisk{Count: own.Count + pkg.Count, MaxScore: own.MaxScore, Band: own.Band, IncludesPackages: true,
		Unscored: own.Unscored + pkg.Unscored, LowerBound: pkg.LowerBound}
	if pkg.MaxScore > own.MaxScore || own.Count == 0 {
		out.MaxScore, out.Band = pkg.MaxScore, pkg.Band
	}
	return out
}
