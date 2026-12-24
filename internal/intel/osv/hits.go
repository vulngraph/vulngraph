package osv

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// cveIDs returns every CVE in lists — aliases first (GHSA and the language
// ecosystems put it there), then upstream (the distro databases) — in order
// and without repeats.
func cveIDs(lists ...[]string) []string {
	var out []string
	for _, list := range lists {
		for _, a := range list {
			if strings.HasPrefix(a, "CVE-") && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// identityCVEs are the CVEs that ARE this advisory for p: the ones a finding
// on p may take as its check id, and so inherit KEV and EPSS through.
//
// OSV's two link fields mean different things. aliases is "the same
// vulnerability in another database". upstream is "the vulnerability this
// one was derived from". For a distribution package, upstream is the same
// code: Debian's libbrotli1 is Google's C library repackaged, and the distro
// databases put the CVE nowhere else. For a language ecosystem, upstream points
// at a different implementation, such as a pure-Go port of a C library, whose
// bug, exploitation and EPSS are not this package's. There it stays context
// (relatedCVEs), not identity. related[] is never read as either.
//
// The rule fails safe: upstream is dropped only for an ecosystem positively
// known to be a language package registry (languageRegistries). Any other
// ecosystem, including a distribution family no list here names yet (Photon,
// openEuler, Azure Linux, Echo, …), keeps its upstream CVE, so KEV and EPSS
// still match it.
func (v Vuln) identityCVEs(p Package) []string {
	if isLanguageRegistry(p.Ecosystem) {
		return cveIDs(v.Aliases)
	}
	return cveIDs(v.Aliases, v.Upstream)
}

// languageRegistries are the OSV ecosystems that are language package
// registries (https://ossf.github.io/osv-schema/#defined-ecosystems), by
// family before any ':' qualifier.
var languageRegistries = map[string]bool{
	"npm": true, "PyPI": true, "Go": true, "Maven": true, "crates.io": true,
	"RubyGems": true, "NuGet": true, "Packagist": true, "Hex": true, "Pub": true,
	"CRAN": true, "Hackage": true, "GHC": true, "opam": true, "Julia": true,
	"SwiftURL": true, "GitHub Actions": true, "VSCode": true, "Bioconductor": true,
}

func isLanguageRegistry(ecosystem string) bool {
	family, _, _ := strings.Cut(ecosystem, ":")
	return languageRegistries[family]
}

// relatedCVEs are upstream CVEs that are context, not identity, for p (see
// identityCVEs).
func (v Vuln) relatedCVEs(p Package) []string {
	identity := v.identityCVEs(p)
	var out []string
	for _, c := range cveIDs(v.Upstream) {
		if !slices.Contains(identity, c) {
			out = append(out, c)
		}
	}
	return out
}

// CheckIDs is what one advisory becomes as findings on p: one per identity CVE
// (identityCVEs). A distro advisory (DSA, USN, RHSA, SUSE-SU) bundles several
// CVEs, and KEV and EPSS match one CVE per finding — keying the finding on the
// first CVE alone would hide a known-exploited CVE listed second. An advisory
// naming no identity CVE keeps its own id, and so does a MAL-* advisory
// whatever it aliases: isMaliciousPackage
// (internal/app/enrich/sources_supply_chain.go) gates on the "MAL-" prefix.
func (v Vuln) CheckIDs(p Package) []string {
	if cves := v.identityCVEs(p); len(cves) > 0 && !IsMalicious(v.ID) {
		return cves
	}
	return []string{v.ID}
}

// Hit is one check id matched on one package, merged across every advisory
// that names it: Debian publishes DSA-5611-1 and DEBIAN-CVE-2023-6246 for the
// same glibc CVE, Ubuntu a USN and an UBUNTU-CVE record, and both answer one
// query. One finding per (check id × package) needs one Hit, decided the same
// way whatever order OSV returned them in.
type Hit struct {
	CheckID string
	// Vuln is the most specific advisory naming the check id — the one naming
	// the fewest others (the per-CVE record over the bundle), then the lowest id.
	// Its summary and details describe the hit.
	Vuln Vuln
	// Severity is the finding's severity. For a distribution package it is the
	// distribution's own rating of this CVE for the package's release when any
	// merged advisory carries one (the highest, a negligible one capped at
	// low); otherwise the highest record severity.
	Severity finding.Severity
	// RecordSeverity is the highest severity any merged advisory's CVSS vector
	// or GHSA label gives — NVD's view — kept as a secondary field when a
	// distribution rating overrides it.
	RecordSeverity finding.Severity
	// DistroRating is the distribution's normalised rating ("unimportant",
	// "negligible", "low", …), "" when none.
	DistroRating string
	// Disputed reports that a merged advisory carries the CVE's DISPUTED marker.
	Disputed bool
	// DataNotice is the notice type when every merged advisory is a CVE-less
	// distribution data notice (dataNotices): severity info, not a
	// vulnerability. "" otherwise.
	DataNotice string
	// Advisories lists every merged advisory id, sorted.
	Advisories []string
	// RelatedCVEs are upstream CVEs of the merged advisories that are context,
	// not identity, for this package (identityCVEs): a different implementation's
	// vulnerability, so neither the check id nor KEV/EPSS comes from them.
	RelatedCVEs []string
	// Additional affected-package records for the same check. Keep even an
	// empty record: that advisory could not independently verify a fix.
	otherAffected [][]affectedPkg
	// pkg is the package the hit was matched on.
	pkg Package
}

// FixedVersion recommends an exact release only when every advisory naming
// this CVE independently supports it for the installed package and stream.
func (h Hit) FixedVersion(p Package) string {
	fix := h.Vuln.FixedVersion(p)
	if fix == "" {
		return ""
	}
	for _, affected := range h.otherAffected {
		if (Vuln{affected: affected}).FixedVersion(p) != fix {
			return ""
		}
	}
	return fix
}

// Hits merges p's advisories into one Hit per check id, sorted by check id.
//
// A distribution rating outranks the record severity: it is the one judgement
// made about the code the package actually ships. Ratings come from the
// per-CVE records (DEBIAN-CVE-*, UBUNTU-CVE-*); the DSA/USN bundles carry none,
// and their default medium must not outvote an "unimportant".
func Hits(p Package, vulns []Vuln) []Hit {
	byCheck := map[string]*Hit{}
	for _, v := range vulns {
		rating := v.distroRating(p)
		for _, check := range v.CheckIDs(p) {
			h := byCheck[check]
			if h == nil {
				h = &Hit{CheckID: check, Vuln: v, RecordSeverity: v.Severity, DataNotice: v.dataNotice(), pkg: p}
				byCheck[check] = h
			} else {
				if h.DataNotice != v.dataNotice() {
					h.DataNotice = "" // one advisory that is not the same notice keeps the hit a vulnerability
				}
				other := v.affected
				if moreSpecific(p, v, h.Vuln) {
					other = h.Vuln.affected
					h.Vuln = v
				}
				h.otherAffected = append(h.otherAffected, other)
			}
			if !slices.Contains(h.Advisories, v.ID) {
				h.Advisories = append(h.Advisories, v.ID)
			}
			if severityRank(v.Severity) > severityRank(h.RecordSeverity) {
				h.RecordSeverity = v.Severity
			}
			if rating != "" && (h.DistroRating == "" || distroRatings[rating].rank > distroRatings[h.DistroRating].rank) {
				h.DistroRating = rating
			}
			h.Disputed = h.Disputed || v.Disputed
			for _, c := range v.relatedCVEs(p) {
				if !slices.Contains(h.RelatedCVEs, c) {
					h.RelatedCVEs = append(h.RelatedCVEs, c)
				}
			}
		}
	}
	out := make([]Hit, 0, len(byCheck))
	for _, h := range byCheck {
		sort.Strings(h.Advisories)
		sort.Strings(h.RelatedCVEs)
		h.Severity = h.RecordSeverity
		if h.DistroRating != "" {
			h.Severity = ratedSeverity(h.DistroRating, h.RecordSeverity)
		}
		if h.DataNotice != "" {
			h.Severity = finding.SeverityInfo
		}
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CheckID < out[j].CheckID })
	return out
}

// Describe titles and describes the hit as a finding. name is the package the
// advisory was asked about (the source package for source-keyed families), so
// every producer writing the same finding id writes the same text. An advisory
// bundling several CVEs is summarised for the bundle ("openssl - security
// update"), so its findings are titled per CVE and say what else it fixes. A
// related upstream CVE is named as context.
func (h Hit) Describe(name string) (title, description string) {
	title, description = h.Vuln.Summary, h.Vuln.Details
	if bundled := h.Vuln.CheckIDs(h.pkg); len(bundled) > 1 {
		title = fmt.Sprintf("%s in %s (%s)", h.CheckID, name, h.Vuln.ID)
		description = strings.TrimSpace(description + "\n\n" + h.Vuln.ID + " also fixes: " + strings.Join(bundled, ", ") + ".")
	}
	if len(h.RelatedCVEs) > 0 {
		description = strings.TrimSpace(description + "\n\nRelated upstream CVE (a different implementation's vulnerability): " + strings.Join(h.RelatedCVEs, ", ") + ".")
	}
	if title == "" {
		title = h.CheckID + " in " + name
	}
	return title, description
}

// Advisory is the hit's advisory reference for finding metadata: every merged
// advisory id, comma-separated.
func (h Hit) Advisory() string { return strings.Join(h.Advisories, ",") }

// Metadata is the advisory half of a finding's metadata, shared by every
// producer writing this hit's finding: the advisory reference; when a
// distribution rating set Severity, that rating and the record severity it
// replaced, so NVD's view stays visible; and the DISPUTED marker. The must-fix
// classifier reads the rating and the marker (internal/app/enrich/mustfix.go).
func (h Hit) Metadata() map[string]string {
	meta := map[string]string{"advisory": h.Advisory()}
	if h.DistroRating != "" {
		meta[finding.DistroSeverityKey] = h.DistroRating
		meta[finding.RecordSeverityKey] = string(h.RecordSeverity)
		meta[finding.DistroRatedPackageKey] = h.pkg.Name
	}
	if h.Disputed {
		meta[finding.DisputedKey] = "true"
	}
	if h.DataNotice != "" {
		meta[finding.DataNoticeKey] = h.DataNotice
	}
	if len(h.RelatedCVEs) > 0 {
		meta[finding.RelatedCVEsKey] = strings.Join(h.RelatedCVEs, ",")
	}
	return meta
}

func moreSpecific(p Package, a, b Vuln) bool {
	if na, nb := len(a.CheckIDs(p)), len(b.CheckIDs(p)); na != nb {
		return na < nb
	}
	return a.ID < b.ID
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 4
	case finding.SeverityHigh:
		return 3
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 1
	}
	return 0
}
