package osv

import (
	"regexp"
	"slices"
	"strings"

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
// enumerates it (linux-aws-7.0 lists 7.0.0-1021.22~24.04.1); it sorts below
// every version p's own entry enumerates; or it sorts above them in another
// upstream X.Y series (the 6.8 linux-aws entry lists 6.8.0 versions only, and
// 7.0.0 is not a later upload of that series). A version above the list in the
// same series (curl 8.5.0-2ubuntu10.17 over a list ending at ...10.16) is kept:
// that is what a stale list looks like. So is an unlisted version inside the
// span. An entry enumerating nothing says nothing, and is kept.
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
	if v.reducedTo != nil {
		return *v.reducedTo == p && v.shipped
	}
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
		if listed(a) || spanAdmits(a.Versions, version) {
			inside = true
		}
	}
	return !enumerated || inside
}

// spanAdmits reports whether version can be one of versions' package by dpkg
// order: not below the lowest, and either not above the highest or above it
// in the same upstream series as some listed version.
func spanAdmits(versions []string, version string) bool {
	lo, hi := versions[0], versions[0]
	for _, v := range versions[1:] {
		if distro.CompareDpkg(v, lo) < 0 {
			lo = v
		}
		if distro.CompareDpkg(v, hi) > 0 {
			hi = v
		}
	}
	switch {
	case distro.CompareDpkg(version, lo) < 0:
		return false
	case distro.CompareDpkg(version, hi) <= 0:
		return true
	}
	return slices.ContainsFunc(versions, func(v string) bool { return upstreamSeries(v) == upstreamSeries(version) })
}

// upstreamSeries is a dpkg version's epoch and the first two components of
// its upstream version: "1:7.0.0-1021.22~24.04.1" -> "1:7.0", "8.5.0-2ubuntu10.17"
// -> "8.5", "2.78+ubuntu24.04" -> "2.78".
func upstreamSeries(v string) string {
	epoch, rest, ok := strings.Cut(v, ":")
	if !ok {
		epoch, rest = "", v
	}
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		rest = rest[:i]
	}
	end := strings.IndexFunc(rest, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if end >= 0 {
		rest = rest[:end]
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return epoch + ":" + strings.Join(parts, ".")
}
