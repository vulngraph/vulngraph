package asset

import (
	"context"
	"fmt"
	"slices"
)

// PackagesOf reads the packages a container image or VM runs (its fresh
// runs_package edges). An account-limited caller gets ErrNotFound for an asset
// outside its accounts, the same answer as an absent id. A failed read is an
// error: an empty list from a failure would read as "runs no packages".
func (s *Service) PackagesOf(ctx context.Context, id string, f PackagesFilter) (InstalledPackages, error) {
	a, err := s.GetInventory(ctx, id)
	if err != nil {
		return InstalledPackages{}, fmt.Errorf("PackagesOf: %w", err)
	}
	if len(f.AccountIn) > 0 && !slices.Contains(f.AccountIn, a.AccountID) {
		return InstalledPackages{}, fmt.Errorf("PackagesOf: %w", ErrNotFound)
	}
	if !HasPackageList(a.Type) {
		return InstalledPackages{}, fmt.Errorf("PackagesOf: %w", ErrNoPackages)
	}
	ids, truncated, err := s.repo.PackagesOfRunner(ctx, id, MaxPackagesRead)
	if err != nil {
		return InstalledPackages{}, fmt.Errorf("PackagesOf: packages of %s: %w", id, err)
	}
	out := InstalledPackages{AssetID: id, Type: a.Type, PackageIDs: ids, Truncated: truncated, InventoryKnown: len(ids) > 0, CVEMatchable: true}
	if packageHostTypes[a.Type] {
		out.InventoryKnown = PackageInventoryKnown(a.Metadata)
		out.CVEMatchable = a.Metadata[MetaPackageCVEMatchable] == "true"
		if !out.CVEMatchable {
			out.CVEGap = a.Metadata[MetaPackageCVEGap]
		}
	}
	return out, nil
}
