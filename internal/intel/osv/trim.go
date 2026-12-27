package osv

import "slices"

// trimmedFor is v keeping only the affected[] entries p's answer reads: a
// decoded distro advisory lists every release × package it touches (Ubuntu
// kernel records carry 130-258 entries and ~11k version strings), and a
// refresh holding thousands of them whole ran a 4 GB worker out of memory.
//
// Every reader of affected[] looks only at entries for the package it is
// asked about, so the kept set answers for p exactly as the whole record
// would (TestTrimmedFor_AnswersAsTheWholeRecord):
//   - p's own entries, by its name (samePackageName) in its own ecosystem or a
//     release targetFor matches: affectsPackage, FixedVersion, distroRating
//     and shippedUnder's own-entry walk;
//   - another package's entry in p's ecosystem that lists p's version:
//     shippedUnder's "the same release ships this version under another
//     source".
//
// The kept entries are a fresh slice, so the dropped entries' version lists
// are not kept alive by the backing array.
func (v Vuln) trimmedFor(p Package) Vuln {
	var kept []affectedPkg
	for _, a := range v.affected {
		if readsEntry(p, a) {
			kept = append(kept, a)
		}
	}
	v.affected = kept
	return v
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
