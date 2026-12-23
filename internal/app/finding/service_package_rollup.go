package finding

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// PackageRollupRepo is the storage a rollup reads. CHRepo implements it.
type PackageRollupRepo interface {
	RollupOpenOnPackages(ctx context.Context, packageIDs []string, top int) (RollupCounts, error)
	ByIDs(ctx context.Context, ids []string) ([]Finding, error)
}

// PackageSource lists the packages an asset runs. asset.Service implements it.
type PackageSource interface {
	PackagesOf(ctx context.Context, id string, f asset.PackagesFilter) (asset.InstalledPackages, error)
}

// PackageRollupService rolls package findings up to the images and hosts that
// run the packages.
type PackageRollupService struct {
	packages PackageSource
	repo     PackageRollupRepo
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
		PackagesTruncated: pkgs.Truncated, InventoryKnown: pkgs.InventoryKnown,
		RollupCounts: RollupCounts{BySeverity: map[Severity]int{}},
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
	return out, nil
}
