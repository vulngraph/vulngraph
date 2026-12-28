package asset

import "errors"

// ErrNoPackages is returned for an asset that does not run packages: only
// container images and virtual machines have a package list.
var ErrNoPackages = errors.New("asset: package lists are defined for container images and virtual machines only")

// MaxPackagesRead bounds how many packages one read returns. A larger image or
// host is reported truncated, so what is derived from the list is a lower bound.
const MaxPackagesRead = 2000

// packageHostTypes are the virtual machines whose runs_package edges are their
// OS package inventory. frontend/src/lib/locations.ts mirrors the list as
// VM_TYPES; TestFrontendVMTypesMatch keeps the two equal.
var packageHostTypes = map[string]bool{
	"ec2_instance": true, "gce_instance": true, "azure_vm": true, "oci_instance": true,
}

// IsPackageHost reports whether the type is a virtual machine whose package
// list is its OS inventory.
func IsPackageHost(assetType string) bool { return packageHostTypes[assetType] }

// Why a virtual machine's risk is a floor of its package CVEs: the same words
// the package rollup uses (finding.BoundInventoryUnknown and
// finding.BoundCVENotMatchable; TestHostRiskBoundsMatchTheRollup pins them).
const (
	RiskBoundInventoryUnknown = "inventory_unknown"
	RiskBoundCVENotMatchable  = "cve_not_matchable"
)

// HostRiskLowerBounds says why a virtual machine's finding rollup is only a
// floor: its package CVEs are raised on the host (refresh_vm_vuln) only from a
// known inventory whose packages an advisory source matches in full, so a host
// with no inventory, or one with a CVE gap, can run a vulnerable package no
// finding names. nil for any other asset, and for a host matched in full.
func HostRiskLowerBounds(a Asset) []string {
	switch {
	case !packageHostTypes[a.Type]:
		return nil
	case !PackageInventoryKnown(a.Metadata):
		return []string{RiskBoundInventoryUnknown}
	case a.Metadata[MetaPackageCVEMatchable] != "true":
		return []string{RiskBoundCVENotMatchable}
	}
	return nil
}

// HasPackageList reports whether assets of the type have a package list: a
// container image or a virtual machine.
func HasPackageList(assetType string) bool {
	return assetType == "container_image" || packageHostTypes[assetType]
}

// PackagesFilter bounds one package-list read. AccountIn limits the read to an
// asset of those accounts (estatescope); empty is no limit.
type PackagesFilter struct {
	AccountIn []string
}

// InstalledPackages is the package list of one container image or VM: the
// packages with a fresh runs_package edge from it.
type InstalledPackages struct {
	AssetID string
	Type    string
	// PackageIDs is up to MaxPackagesRead package asset ids; Truncated means
	// more exist.
	PackageIDs []string
	Truncated  bool
	// InventoryKnown is true when the list is a complete observation of what
	// the asset runs. A VM says so itself (PackageInventoryKnown); an image
	// with no recorded packages was either never scanned or holds none, which
	// the graph cannot tell apart, so it is unknown.
	InventoryKnown bool
	// CVEMatchable is false for a VM whose OS no advisory feed fully covers
	// (MetaPackageCVEMatchable not "true"): a complete package list on it still
	// cannot support a "no CVEs" verdict. Images carry their own gap as a
	// coverage finding, so it is true for them.
	CVEMatchable bool
	// CVEGap is why CVEMatchable is false (MetaPackageCVEGap, a CVEGap*
	// value); "" when it is true or the collector named no reason.
	CVEGap string
}
