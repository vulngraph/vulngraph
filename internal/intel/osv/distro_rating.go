package osv

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/distro"
)

// A distribution rates each CVE for the code it actually ships, and that rating
// is often far from NVD's: Debian marks CVE-2019-1010022 (a glibc stack-guard
// "bypass" upstream calls a non-bug) "unimportant" while its NVD vector scores
// 9.8. Debian publishes the rating per package and release as
// affected[].ecosystem_specific.urgency; Ubuntu publishes its priority as a
// severity[] entry of type "Ubuntu". Neither is a CVSS vector, so
// resolveSeverity never saw them and every distro finding wore NVD's number.
//
// distroRatings normalises both vocabularies. A rating outside it ("not yet
// assigned", "untriaged", "end-of-life", empty) is no rating, and the record's
// own severity stands.
var distroRatings = map[string]struct {
	rank     int
	severity finding.Severity
}{
	"unimportant": {0, finding.SeverityLow},
	"negligible":  {0, finding.SeverityLow},
	"low":         {1, finding.SeverityLow},
	"medium":      {2, finding.SeverityMedium},
	"high":        {3, finding.SeverityHigh},
	"critical":    {4, finding.SeverityCritical},
}

// negligibleRating reports a rating that says the distribution does not treat
// the CVE as a security issue in its build.
func negligibleRating(rating string) bool {
	return rating == "unimportant" || rating == "negligible"
}

// normaliseRating lowercases a rating and drops Debian's trailing '*' marks
// ("low*" is a provisional low), returning "" for anything distroRatings does
// not know.
func normaliseRating(raw string) string {
	r := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "*")
	if _, ok := distroRatings[r]; !ok {
		return ""
	}
	return r
}

// distroRating is the distribution's rating of v for p's package and release,
// "" when p is not a distribution package or the record carries none. Debian's
// urgency differs per package and release (DEBIAN-CVE-2023-4039 is
// "unimportant" for gcc-11 and "not yet assigned" for gcc-12 in the same
// release), so only the affected entry for p's own (ecosystem, name) counts.
func (v Vuln) distroRating(p Package) string {
	if v.reducedTo != nil {
		if *v.reducedTo != p {
			return ""
		}
		return v.rating
	}
	fam, ok := distro.FamilyOf(p.Ecosystem)
	if !ok {
		return ""
	}
	for _, a := range v.affected {
		if a.Package.Ecosystem == p.Ecosystem && a.Package.Name == p.Name {
			if r := normaliseRating(a.EcosystemSpecific.Urgency); r != "" {
				return r
			}
		}
	}
	for _, s := range v.scores {
		if strings.EqualFold(s.Type, fam.Name) {
			if r := normaliseRating(s.Score); r != "" {
				return r
			}
		}
	}
	return ""
}

// ratedSeverity is the finding severity for a distribution rating. A
// negligible rating caps the record's severity at low rather than raising a
// lower one.
func ratedSeverity(rating string, record finding.Severity) finding.Severity {
	if negligibleRating(rating) && severityRank(record) < severityRank(finding.SeverityLow) {
		return record
	}
	return distroRatings[rating].severity
}

// isDisputed reports the CVE program's DISPUTED marker at the head of a
// description. OSV records copy it from the CVE text in both spellings,
// "** DISPUTED **" and "**DISPUTED**" (DEBIAN-CVE-2023-4039).
func isDisputed(text string) bool {
	rest, ok := strings.CutPrefix(strings.TrimSpace(text), "**")
	if !ok {
		return false
	}
	rest, ok = strings.CutPrefix(strings.TrimSpace(rest), "DISPUTED")
	return ok && strings.HasPrefix(strings.TrimSpace(rest), "**")
}
