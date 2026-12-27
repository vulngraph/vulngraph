package osv

import (
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/rpmver"
)

// FixedVersion returns an exact published fix for the package version OSV matched.
// A query hit establishes vulnerability, but does not identify which fixed
// event to recommend across reintroductions or multiple matching streams.
func (v Vuln) FixedVersion(p Package) string {
	if v.reducedTo != nil {
		if *v.reducedTo != p {
			return ""
		}
		return v.fixed
	}
	if p.Version == "" {
		return ""
	}
	target := targetFor(p.Ecosystem)
	var intervals []fixInterval
	var listed []string
	var opaqueFix string
	for _, a := range v.affected {
		if !samePackageName(p.Ecosystem, a.Package.Name, p.Name) || !target.match(a.Package.Ecosystem) {
			continue
		}
		listed = append(listed, a.Versions...)
		if len(a.Ranges) == 0 && (len(a.Versions) == 0 || slices.Contains(a.Versions, p.Version)) {
			return ""
		}
		entryContains := false
		for _, r := range a.Ranges {
			order := versionOrder(a.Package.Ecosystem, r.Type)
			// An ecosystem with no ordering at all attributes a one-interval
			// range wherever it starts (singleInterval).
			unordered := order == nil
			// The PyPI ordering covers plain releases only; a range naming any
			// other version keeps the unordered rule below, from 0 only.
			if order != nil && a.Package.Ecosystem == "PyPI" && !allOrderable(r.Events, p.Version, order) {
				order = nil
			}
			if order == nil {
				fix, ok := singleInterval(r.Type, r.Events, a.Versions, unordered)
				if !ok || (opaqueFix != "" && opaqueFix != fix) {
					return ""
				}
				opaqueFix = fix
				continue
			}
			ranges, ok := orderedFixIntervals(r.Events, order)
			if !ok {
				return ""
			}
			if _, ok := order(p.Version, p.Version); !ok {
				return ""
			}
			for _, interval := range ranges {
				entryContains = entryContains || interval.contains(p.Version)
			}
			intervals = append(intervals, ranges...)
		}
		if !entryContains && slices.Contains(a.Versions, p.Version) {
			return ""
		}
	}
	if opaqueFix != "" {
		if len(intervals) > 0 || opaqueFix == p.Version || slices.Contains(listed, opaqueFix) {
			return ""
		}
		return opaqueFix
	}
	candidate := ""
	for _, interval := range intervals {
		if !interval.contains(p.Version) {
			continue
		}
		fix := interval.end.Fixed
		if fix == "" || (candidate != "" && candidate != fix) {
			return ""
		}
		candidate = fix
	}
	if candidate == "" || slices.Contains(listed, candidate) {
		return ""
	}
	// A boundary for one range may itself be vulnerable in a different range
	// or explicitly named as an affected version.
	for _, interval := range intervals {
		if _, ok := interval.order(candidate, candidate); !ok || interval.contains(candidate) {
			return ""
		}
		for _, ver := range listed {
			if n, ok := interval.order(ver, candidate); ok && n == 0 {
				return ""
			}
		}
	}
	return candidate
}

// singleInterval returns the fix of a range that is exactly one interval,
// [introduced, fixed), read without a version ordering. OSV already matched
// the installed version, and a range of one interval can have matched it only
// there, so its fixed event is the fix. [0, fixed) always qualifies. An
// interval starting above 0 qualifies only for an ecosystem with no ordering
// at all (anyStart: Alpine, Maven, ...) and an entry listing no versions,
// since a listed version below the interval may be what matched: Alpine's
// openssl [3.5.0, 3.5.7-r0) names 3.5.7-r0 for 3.5.5-r0. Anything else (more
// events, a last_affected or limit end, a commit range) names no fix.
func singleInterval(typ string, events []rangeEvent, listed []string, anyStart bool) (string, bool) {
	if typ != "ECOSYSTEM" || len(events) != 2 {
		return "", false
	}
	intro, fix := events[0], events[1]
	if fix.Introduced != "" {
		intro, fix = fix, intro
	}
	if intro.Introduced == "" || intro != (rangeEvent{Introduced: intro.Introduced}) ||
		fix.Fixed == "" || fix != (rangeEvent{Fixed: fix.Fixed}) || fix.Fixed == intro.Introduced {
		return "", false
	}
	if intro.Introduced != "0" && (!anyStart || len(listed) > 0) {
		return "", false
	}
	return fix.Fixed, true
}

type compareVersions func(a, b string) (int, bool)

func versionOrder(ecosystem, kind string) compareVersions {
	family, _, _ := strings.Cut(ecosystem, ":")
	if kind == "SEMVER" || (kind == "ECOSYSTEM" && (family == "Go" || family == "npm" || family == "crates.io")) {
		return func(a, b string) (int, bool) {
			a = "v" + strings.TrimPrefix(a, "v")
			b = "v" + strings.TrimPrefix(b, "v")
			return semver.Compare(a, b), semver.IsValid(a) && semver.IsValid(b)
		}
	}
	if kind == "ECOSYSTEM" {
		switch family {
		case "PyPI":
			return comparePyPIRelease
		case "Debian", "Ubuntu":
			return func(a, b string) (int, bool) { return distro.CompareDpkg(a, b), true }
		case "Red Hat", "SUSE", "openSUSE", "AlmaLinux", "Rocky Linux":
			return func(a, b string) (int, bool) { return rpmver.Compare(a, b), true }
		}
	}
	return nil
}

// samePackageName compares an advisory's package name with the installed
// one. PyPI names are case- and separator-insensitive (PEP 503): an image
// that installed "Brotli" has the "brotli" an advisory names.
func samePackageName(ecosystem, advisory, installed string) bool {
	if ecosystem == "PyPI" {
		return normalizePyPIName(advisory) == normalizePyPIName(installed)
	}
	return advisory == installed
}

func normalizePyPIName(name string) string {
	var b strings.Builder
	sep := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(r)
	}
	return b.String()
}

// comparePyPIRelease orders PyPI versions made only of numeric release
// segments ("1.2.1"; "1.2" equals "1.2.0", as PEP 440 pads with zeros).
// Pre-, post-, dev- and local versions report no order, so a range over them
// names no fix rather than a guessed one.
func comparePyPIRelease(a, b string) (int, bool) {
	as, okA := pypiRelease(a)
	bs, okB := pypiRelease(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range max(len(as), len(bs)) {
		var x, y uint64
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func allOrderable(events []rangeEvent, installed string, order compareVersions) bool {
	if _, ok := order(installed, installed); !ok {
		return false
	}
	for _, e := range events {
		if v := e.version(); e.Introduced != "0" {
			if _, ok := order(v, v); !ok {
				return false
			}
		}
	}
	return true
}

func pypiRelease(v string) ([]uint64, bool) {
	parts := strings.Split(v, ".")
	out := make([]uint64, len(parts))
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

type fixInterval struct {
	start string
	end   rangeEvent // empty for an open interval
	order compareVersions
}

func (i fixInterval) contains(version string) bool {
	if i.start != "0" {
		if n, _ := i.order(version, i.start); n < 0 {
			return false
		}
	}
	if i.end == (rangeEvent{}) {
		return true
	}
	n, _ := i.order(version, i.end.version())
	return n < 0 || (n == 0 && i.end.LastAffected != "")
}

func orderedFixIntervals(events []rangeEvent, order compareVersions) ([]fixInterval, bool) {
	if len(events) == 0 {
		return nil, false
	}
	ordered := slices.Clone(events)
	for _, e := range ordered {
		v := e.version()
		if v == "" || (e != (rangeEvent{Introduced: v}) && e != (rangeEvent{Fixed: v}) && e != (rangeEvent{LastAffected: v})) {
			return nil, false
		}
		if e.Introduced != "0" {
			if _, ok := order(v, v); !ok {
				return nil, false
			}
		}
	}
	slices.SortStableFunc(ordered, func(a, b rangeEvent) int {
		if a.Introduced == "0" && b.Introduced != "0" {
			return -1
		}
		if b.Introduced == "0" && a.Introduced != "0" {
			return 1
		}
		n, _ := order(a.version(), b.version())
		return n
	})
	var out []fixInterval
	var start string
	for _, e := range ordered {
		if e.Introduced != "" {
			if start != "" {
				return nil, false
			}
			start = e.Introduced
			continue
		}
		if start == "" {
			return nil, false
		}
		out = append(out, fixInterval{start, e, order})
		start = ""
	}
	if start != "" {
		out = append(out, fixInterval{start, rangeEvent{}, order})
	}
	return out, true
}
