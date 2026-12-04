package osv

import (
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/rpmver"
)

// FixedVersion returns an exact published fix for the package version OSV matched.
// A query hit establishes vulnerability, but does not identify which fixed
// event to recommend across reintroductions or multiple matching streams.
func (v Vuln) FixedVersion(p Package) string {
	if p.Version == "" {
		return ""
	}
	target := targetFor(p.Ecosystem)
	var intervals []fixInterval
	var listed []string
	var opaqueFix string
	for _, a := range v.affected {
		if a.Package.Name != p.Name || !target.match(a.Package.Ecosystem) {
			continue
		}
		listed = append(listed, a.Versions...)
		if len(a.Ranges) == 0 && (len(a.Versions) == 0 || slices.Contains(a.Versions, p.Version)) {
			return ""
		}
		entryContains := false
		for _, r := range a.Ranges {
			order := versionOrder(a.Package.Ecosystem, r.Type)
			if order == nil {
				// OSV already matched this package version. Without a local ordering
				// only a single all-versions-before-fixed interval is attributable.
				if r.Type != "ECOSYSTEM" || len(r.Events) != 2 {
					return ""
				}
				intro, fix := r.Events[0], r.Events[1]
				if fix.Introduced == "0" {
					intro, fix = fix, intro
				}
				if intro != (rangeEvent{Introduced: "0"}) || fix.Fixed == "" || fix != (rangeEvent{Fixed: fix.Fixed}) || (opaqueFix != "" && opaqueFix != fix.Fixed) {
					return ""
				}
				opaqueFix = fix.Fixed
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
		case "Debian", "Ubuntu":
			return func(a, b string) (int, bool) { return distro.CompareDpkg(a, b), true }
		case "Red Hat", "SUSE", "openSUSE", "AlmaLinux", "Rocky Linux":
			return func(a, b string) (int, bool) { return rpmver.Compare(a, b), true }
		}
	}
	return nil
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
