// Package purl holds the package-URL string operations the producers, the
// reconciles and the reasoning fingerprint share. It is pure string handling:
// the purl a package node is keyed by is minted in internal/scanner/pkginventory.
package purl

import "strings"

// DistroKey is the purl spec's qualifier naming a distribution package's
// release (pkg:deb/debian/x@1?distro=debian-12).
const DistroKey = "distro"

// WithoutDistro strips a distribution package's distro qualifier, returning
// the id the package was keyed by before its release was part of it, and
// whether p carried one. Any other qualifier stays.
func WithoutDistro(p string) (string, bool) {
	base, query, ok := strings.Cut(p, "?")
	if !ok {
		return p, false
	}
	var kept []string
	had := false
	for _, kv := range strings.Split(query, "&") {
		if k, _, _ := strings.Cut(kv, "="); k == DistroKey {
			had = true
			continue
		}
		kept = append(kept, kv)
	}
	if len(kept) > 0 {
		base += "?" + strings.Join(kept, "&")
	}
	return base, had
}
