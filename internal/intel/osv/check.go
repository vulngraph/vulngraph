package osv

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/pkgversion"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// maxRepoPackagesChecked bounds the packages one repository read judges.
const maxRepoPackagesChecked = 2000

// ScannedAtReader returns when each package was last scanned in full
// (osv_scanned_packages); sqlcgen.Queries implements it.
type ScannedAtReader interface {
	GetPackagesScannedAt(ctx context.Context, arg sqlcgen.GetPackagesScannedAtParams) ([]sqlcgen.OsvScannedPackage, error)
}

// DependencyPackageReader lists the packages a repository's SBOM names;
// asset.Service implements it.
type DependencyPackageReader interface {
	DependencyPackages(ctx context.Context, repoID string, limit int) ([]asset.Asset, bool, error)
}

// CheckReader says whether refresh_osv has checked a package against
// advisories yet, or how many of a repository's packages it has not
// (asset.AdvisoryCheckReader).
type CheckReader struct {
	scanned  ScannedAtReader
	packages DependencyPackageReader
}

func NewCheckReader(scanned ScannedAtReader, packages DependencyPackageReader) *CheckReader {
	return &CheckReader{scanned: scanned, packages: packages}
}

// AdvisoryCheck applies to a package and to a github_repo with SBOM packages.
func (r *CheckReader) AdvisoryCheck(ctx context.Context, a asset.Asset) (asset.AdvisoryCheck, bool, error) {
	switch a.Type {
	case "package":
		checks, err := r.checks(ctx, []asset.Asset{a})
		if err != nil {
			return asset.AdvisoryCheck{}, false, fmt.Errorf("AdvisoryCheck: %w", err)
		}
		return checks[0], true, nil
	case "github_repo":
		if r.packages == nil {
			return asset.AdvisoryCheck{}, false, nil
		}
		pkgs, truncated, err := r.packages.DependencyPackages(ctx, a.ID, maxRepoPackagesChecked)
		if err != nil {
			return asset.AdvisoryCheck{}, false, fmt.Errorf("AdvisoryCheck: %w", err)
		}
		if len(pkgs) == 0 {
			return asset.AdvisoryCheck{}, false, nil
		}
		checks, err := r.checks(ctx, pkgs)
		if err != nil {
			return asset.AdvisoryCheck{}, false, fmt.Errorf("AdvisoryCheck: %w", err)
		}
		return asset.SummarizeAdvisoryChecks(pkgs, checks, truncated), true, nil
	}
	return asset.AdvisoryCheck{}, false, nil
}

// checks is each package's state, in order. A package is checked only when
// refresh_osv read its advisories in full after the package node first
// appeared: one first seen after that scan (a new image shipping a scanned
// version) has had no finding recorded for it yet.
func (r *CheckReader) checks(ctx context.Context, pkgs []asset.Asset) ([]asset.AdvisoryCheck, error) {
	out := make([]asset.AdvisoryCheck, len(pkgs))
	keys := make([]Package, len(pkgs))
	var params sqlcgen.GetPackagesScannedAtParams
	for i, a := range pkgs {
		p, state := QueryFor(a.Metadata)
		if state != "" {
			out[i] = asset.AdvisoryCheck{State: state, Reason: notQueriedReason[state]}
			continue
		}
		keys[i] = p
		params.Ecosystems = append(params.Ecosystems, p.Ecosystem)
		params.Names = append(params.Names, p.Name)
		params.Versions = append(params.Versions, p.Version)
	}
	scannedAt := map[Package]time.Time{}
	if len(params.Ecosystems) > 0 {
		rows, err := r.scanned.GetPackagesScannedAt(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("checks: %w", err)
		}
		for _, row := range rows {
			scannedAt[Package{Ecosystem: row.Ecosystem, Name: row.Name, Version: row.Version}] = row.ScannedAt
		}
	}
	for i, a := range pkgs {
		if out[i].State != "" {
			continue
		}
		at, ok := scannedAt[keys[i]]
		if !ok || (!a.FirstDiscoveredAt.IsZero() && a.FirstDiscoveredAt.After(at)) {
			out[i] = asset.AdvisoryCheck{State: asset.AdvisoryNotChecked, Reason: asset.NotCheckedReason}
			continue
		}
		out[i] = asset.AdvisoryCheck{State: asset.AdvisoryChecked, CheckedAt: at}
	}
	return out, nil
}

var notQueriedReason = map[string]string{
	asset.AdvisoryNotCheckable: "no version an advisory can be matched against (an unpinned dependency)",
	asset.AdvisoryOtherFeed:    "an ecosystem the OSV advisory match does not serve; the distro advisory feeds match it, or nothing does",
	asset.AdvisoryReleaseUnknown: "a distribution package whose release was not read: its advisories are published per release, " +
		"and the release-less ecosystem holds every release's, so it is not matched against any",
}

// QueryFor is how refresh_osv asks for a package node (internal/jobs/osv.go),
// from its metadata, or the state of a package it never asks for:
// asset.AdvisoryNotCheckable, asset.AdvisoryOtherFeed or
// asset.AdvisoryReleaseUnknown (distro.ReleaseUnknown). Source-keyed
// distributions are asked by source package at the source version
// (distro.AdvisoryQuery).
func QueryFor(meta map[string]string) (Package, string) {
	eco := meta["ecosystem"]
	name, version := distro.AdvisoryQuery(eco, meta["package"], meta["version"],
		meta[pkginventory.MetaSourcePackage], meta[pkginventory.MetaSourceVersion])
	p := Package{Ecosystem: eco, Name: name, Version: version}
	switch {
	case p.Ecosystem == "" || p.Name == "" || p.Version == "" || p.Version == "0.0.0" || !ExactVersion(p):
		return p, asset.AdvisoryNotCheckable
	case !Supported(eco):
		return p, asset.AdvisoryOtherFeed
	case distro.ReleaseUnknown(eco):
		return p, asset.AdvisoryReleaseUnknown
	}
	return p, ""
}

// ExactVersion says whether a coordinate has a single queryable version.
func ExactVersion(p Package) bool {
	decoded, err := pkgversion.Decode(p.Version)
	return err == nil && pkgversion.IsExact(p.Ecosystem, decoded)
}

func decodedPackage(p Package) Package {
	if version, err := pkgversion.Decode(p.Version); err == nil {
		p.Version = version
	}
	return p
}
