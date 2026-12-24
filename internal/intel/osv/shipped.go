package osv

import (
	"regexp"
	"slices"
)

// binNMU is the "+bN" suffix of a Debian binary-only rebuild. A binNMU binary
// carries a version its source never had ("1.2-3+b1" from source "1.2-3"), and
// advisories enumerate source versions.
var binNMU = regexp.MustCompile(`\+b[0-9]+$`)

// ShippedUnder keeps the advisories that describe a package the distribution
// shipped under p's name at p's version.
//
// It is for a source-keyed distribution's binary asked by its OWN name because
// its source is unknown (dpkg read through SSM or GCP OS Config). OSV answers
// by range, so the binary matches whatever source package happens to share its
// name, at whatever version: Ubuntu 24.04's "linux-aws" binary from the
// linux-aws-7.0 kernel (7.0.0-1021.22~24.04.1) is held against the linux-aws
// SOURCE, the 6.8 kernel, and every 6.8 CVE left unfixed reads as open on the
// 7.0 kernel. Debian and Ubuntu records enumerate each release's versions in
// affected[].versions, so a version the source never published is a different
// package: the advisory is dropped. An entry that enumerates no versions says
// nothing either way and is kept.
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
	enumerated := false
	for _, a := range v.affected {
		if a.Package.Ecosystem != p.Ecosystem || a.Package.Name != p.Name || len(a.Versions) == 0 {
			continue
		}
		enumerated = true
		if slices.Contains(a.Versions, p.Version) || slices.Contains(a.Versions, binNMU.ReplaceAllString(p.Version, "")) {
			return true
		}
	}
	return !enumerated
}
