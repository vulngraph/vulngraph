package osv

import "slices"

// keepAffected returns the affected[] entries any of the askers can read: a
// decoded distro advisory lists every release × package it touches (Ubuntu
// kernel records carry 130-258 entries and ~11k version strings), and a
// refresh holding thousands of them whole ran a 4 GB worker out of memory.
//
// Every reader of affected[] looks only at entries for its own package, so the
// kept set answers each asker exactly as the whole record would:
//   - p's own entries, by its name (samePackageName) in its own ecosystem or a
//     release targetFor matches: affectsPackage, FixedVersion, distroRating
//     and shippedUnder's own-entry walk;
//   - another package's entry in p's ecosystem that lists p's version:
//     shippedUnder's "the same release ships this version under another
//     source".
//
// The result is a fresh slice, so the dropped entries' version lists are not
// kept alive by the backing array.
func keepAffected(affected []affectedPkg, askers []Package) []affectedPkg {
	var kept []affectedPkg
	for _, a := range affected {
		if slices.ContainsFunc(askers, func(p Package) bool { return readsEntry(p, a) }) {
			kept = append(kept, a)
		}
	}
	return kept
}

// readsEntry reports whether any affected[] reader asked about p looks at a.
func readsEntry(p Package, a affectedPkg) bool {
	if samePackageName(p.Ecosystem, a.Package.Name, p.Name) {
		return a.Package.Ecosystem == p.Ecosystem || targetFor(p.Ecosystem).match(a.Package.Ecosystem)
	}
	if a.Package.Ecosystem != p.Ecosystem {
		return false
	}
	version := binNMU.ReplaceAllString(p.Version, "")
	return slices.Contains(a.Versions, p.Version) || slices.Contains(a.Versions, version)
}
