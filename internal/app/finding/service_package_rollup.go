package finding

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// PackageRollupRepo is the storage a rollup reads. CHRepo implements it.
type PackageRollupRepo interface {
	RollupOpenOnPackages(ctx context.Context, packageIDs []string, top int) (RollupCounts, error)
	ByIDs(ctx context.Context, ids []string) ([]Finding, error)
	ByResourceIDs(ctx context.Context, ids []string) ([]Finding, error)
}

// PackageSource lists the packages an asset runs. asset.Service implements it.
type PackageSource interface {
	PackagesOf(ctx context.Context, id string, f asset.PackagesFilter) (asset.InstalledPackages, error)
}

// PackageRollupService rolls package findings up to the images and hosts that
// run the packages.
type PackageRollupService struct {
	packages     PackageSource
	repo         PackageRollupRepo
	suppressions Suppressions // nil => suppression standing unknown
	kev          KEVFeed      // nil => the KEV flags are unknown
}

// KEVFeed says whether the KEV flags' coverage is known.
type KEVFeed interface {
	KEVKnown(ctx context.Context) (known bool, reason string, refreshedAt *time.Time)
}

// WithKEVFeed wires the KEV feed state. Without it the rollup's KEV count and
// flags are reported unknown.
func (s *PackageRollupService) WithKEVFeed(k KEVFeed) *PackageRollupService {
	s.kev = k
	return s
}

// WithSuppressions wires the suppression standing of the top findings. Without
// it, or when it fails, the rollup says the standing is unknown.
func (s *PackageRollupService) WithSuppressions(sp Suppressions) *PackageRollupService {
	s.suppressions = sp
	return s
}

func NewPackageRollupService(packages PackageSource, repo PackageRollupRepo) *PackageRollupService {
	return &PackageRollupService{packages: packages, repo: repo}
}

// OnPackagesOf rolls up the open findings on the packages of one container
// image or VM. accountIn limits the read to an asset of those accounts: package
// findings are shared across accounts, so an account-limited caller is counted
// only the findings reached through an in-scope image or host. It returns
// asset.ErrNotFound for an unknown or out-of-scope asset and asset.ErrNoPackages
// for one that runs no packages; any failed read fails the call.
func (s *PackageRollupService) OnPackagesOf(ctx context.Context, assetID string, accountIn []string, top int) (PackageRollup, error) {
	if top <= 0 {
		top = DefaultRollupTop
	}
	top = min(top, MaxRollupTop)
	pkgs, err := s.packages.PackagesOf(ctx, assetID, asset.PackagesFilter{AccountIn: accountIn})
	if err != nil {
		return PackageRollup{}, fmt.Errorf("OnPackagesOf: %w", err)
	}
	out := PackageRollup{
		AssetID: assetID, AssetType: pkgs.Type, PackagesRead: len(pkgs.PackageIDs),
		PackagesTruncated: pkgs.Truncated, InventoryKnown: pkgs.InventoryKnown, CVEMatchable: pkgs.CVEMatchable, CVEGap: pkgs.CVEGap,
		RollupCounts:     RollupCounts{BySeverity: map[Severity]int{}},
		KEVUnknownReason: KEVStateNotWired,
	}
	if s.kev != nil {
		out.KEVKnown, out.KEVUnknownReason, out.KEVRefreshedAt = s.kev.KEVKnown(ctx)
	}
	if pkgs.Type == "container_image" {
		if out.CoverageGaps, err = s.coverageGaps(ctx, assetID); err != nil {
			return PackageRollup{}, fmt.Errorf("OnPackagesOf: %w", err)
		}
	}
	if len(pkgs.PackageIDs) == 0 {
		return out, nil
	}
	counts, err := s.repo.RollupOpenOnPackages(ctx, pkgs.PackageIDs, top)
	if err != nil {
		return PackageRollup{}, fmt.Errorf("OnPackagesOf: %w", err)
	}
	if counts.BySeverity == nil {
		counts.BySeverity = map[Severity]int{}
	}
	out.RollupCounts = counts
	if len(counts.TopRefs) == 0 {
		return out, nil
	}
	ids := make([]string, len(counts.TopRefs))
	for i, r := range counts.TopRefs {
		ids[i] = r.ID
	}
	rows, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return PackageRollup{}, fmt.Errorf("OnPackagesOf: hydrate %d findings: %w", len(ids), err)
	}
	byID := make(map[string]Finding, len(rows))
	for _, f := range rows {
		byID[f.ID] = f
	}
	for _, r := range counts.TopRefs {
		if f, ok := byID[r.ID]; ok {
			out.Top = append(out.Top, f)
		}
	}
	if len(out.Top) > 0 && out.Top[0].Score == out.MaxScore {
		out.MaxScoreBand = out.Top[0].ScoreBand
	}
	s.attachStanding(ctx, &out)
	return out, nil
}

// coverageGaps returns the check ids of the image's open coverage findings. A
// failed read fails the rollup: without it a partly scanned image would read clean.
func (s *PackageRollupService) coverageGaps(ctx context.Context, imageID string) ([]string, error) {
	rows, err := s.repo.ByResourceIDs(ctx, []string{imageID})
	if err != nil {
		return nil, fmt.Errorf("coverage findings of %s: %w", imageID, err)
	}
	var gaps []string
	for _, f := range rows {
		if (f.CheckID == OSCoverageCheckID || f.CheckID == LanguageCoverageCheckID) && !f.Resolved() && !slices.Contains(gaps, f.CheckID) {
			gaps = append(gaps, f.CheckID)
		}
	}
	slices.Sort(gaps)
	return gaps, nil
}

// attachStanding reads the suppression standing of the top findings. A failed
// or unwired read leaves it unknown; it never fails the rollup, whose counts do
// not depend on it.
func (s *PackageRollupService) attachStanding(ctx context.Context, out *PackageRollup) {
	if s.suppressions == nil || len(out.Top) == 0 {
		return
	}
	active, expired, err := s.suppressions.SuppressionStates(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("finding: package rollup suppression standing unavailable")
		return
	}
	out.Standing = make(map[string]Standing, len(out.Top))
	for _, f := range out.Top {
		_, sup := active[f.ID]
		_, exp := expired[f.ID]
		out.Standing[f.ID] = Standing{Suppressed: sup, ExceptionExpired: exp}
	}
	out.StandingKnown = true
}
