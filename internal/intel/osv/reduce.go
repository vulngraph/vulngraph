package osv

// reducedFor is v reduced to the answer it gives p. A decoded distro advisory
// lists every release × package it touches (Ubuntu kernel records carry
// 130-258 entries and ~11k version strings), and a kernel source names
// 10-13k advisories, so even one package's own entries, kept per
// (package, advisory) pair across a fleet's kernels, run past a gigabyte.
//
// affected[] and severity[] are read by three per-package questions only:
// FixedVersion, distroRating and shippedUnder. Their answers for p are
// computed here and the arrays dropped; the reduced record answers those
// questions from the stored results, and every other field (id, aliases,
// upstream, summary, details, severity, disputed) is kept as it is — their
// strings are shared with every other package's reduction of the same
// record, not copied. affectsPackage, withdrawn and noAffected are decided
// before the reduction (match). TestQueryEach_MatchesTheWholeRecordPath pins
// that findings come out exactly as from the whole record.
func (v Vuln) reducedFor(p *Package) Vuln {
	original := p
	decoded := decodedPackage(*p)
	p = &decoded
	v.fixed, v.rating, v.shipped = v.FixedVersion(*p), v.distroRating(*p), v.shippedUnder(*p)
	v.reducedTo = original
	v.affected, v.scores = nil, nil
	return v
}

// pairBytes is the accounted cost of one reduced (package, advisory) pair: the
// Vuln struct (TestPairBytesCoversTheStruct keeps it honest) plus its own
// fixed and rating strings.
func pairBytes(v Vuln) int64 {
	return vulnStructBytes + int64(len(v.fixed)+len(v.rating))
}

// vulnStructBytes is the size of a Vuln on 64-bit platforms.
const vulnStructBytes = 240

// sharedBytes is the accounted cost of one record's fields shared by every
// package's reduction of it: the strings and slices the reductions point at.
func sharedBytes(v Vuln) int64 {
	n := 64 + len(v.ID) + len(v.Summary) + len(v.Details) + len(v.Severity)
	for _, s := range v.Aliases {
		n += 16 + len(s)
	}
	for _, s := range v.Upstream {
		n += 16 + len(s)
	}
	return int64(n)
}
