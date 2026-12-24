package osv

import (
	"regexp"
	"slices"

	"github.com/vulngraph/vulngraph/internal/distro"
)

// binNMU is the "+bN" suffix of a Debian binary-only rebuild. A binNMU binary
// carries a version its source never had ("1.2-3+b1" from source "1.2-3"), and
// advisories enumerate source versions.
var binNMU = regexp.MustCompile(`\+b[0-9]+$`)

// ShippedUnder keeps the advisories that may describe a package the
// distribution shipped under p's name at p's version.
//
// It is for a source-keyed distribution's binary asked by its OWN name because
// its source is unknown (dpkg read through SSM or GCP OS Config). OSV answers
// by range, so the binary matches whatever source package happens to share its
// name, at whatever version: Ubuntu 24.04's "linux-aws" binary from the
// linux-aws-7.0 kernel (7.0.0-1021.22~24.04.1) is held against the linux-aws
// SOURCE, the 6.8 kernel, and every 6.8 CVE left unfixed reads as open on the
// 7.0 kernel.
//
// An advisory is dropped only on positive evidence the version belongs to
// another package: another source's entry of the same record and release
// enumerates it (linux-aws-7.0 lists 7.0.0-1021.22~24.04.1), or it sorts
// outside every version p's own entry enumerates (the 6.8 linux-aws entry
// spans 6.8.0 versions only). A version inside the enumerated span that the
// list merely lacks is kept: the list may be stale. An entry enumerating
// nothing says nothing, and is kept.
func ShippedUnder(p Package, vulns []Vuln) []Vuln {
	var out []Vuln
	for _, v := range vulns {
		if v.shippedUnder(p) {
			out = append(out, v)
		}
	}
	return out
}

func (v Vuln) shippedUnder(p Package) bool {
	version := binNMU.ReplaceAllString(p.Version, "")
	listed := func(a affectedPkg) bool {
		return slices.Contains(a.Versions, p.Version) || slices.Contains(a.Versions, version)
	}
	for _, a := range v.affected {
		if a.Package.Ecosystem == p.Ecosystem && a.Package.Name != p.Name && listed(a) {
			return false // the same release ships this version under another source
		}
	}
	enumerated, inside := false, false
	for _, a := range v.affected {
		if a.Package.Ecosystem != p.Ecosystem || a.Package.Name != p.Name || len(a.Versions) == 0 {
			continue
		}
		enumerated = true
		if listed(a) || withinSpan(a.Versions, version) {
			inside = true
		}
	}
	return !enumerated || inside
}

// withinSpan reports whether version sorts between the lowest and highest of
// versions, by dpkg order (inclusive).
func withinSpan(versions []string, version string) bool {
	lo, hi := versions[0], versions[0]
	for _, v := range versions[1:] {
		if distro.CompareDpkg(v, lo) < 0 {
			lo = v
		}
		if distro.CompareDpkg(v, hi) > 0 {
			hi = v
		}
	}
	return distro.CompareDpkg(version, lo) >= 0 && distro.CompareDpkg(version, hi) <= 0
}
