package enrich

import (
	"context"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/distro"
)

// advisoryDownrated reports a package finding whose advisory itself says the
// CVE is not a vulnerability worth fixing urgently (osv.Hit.Metadata): the CVE
// is DISPUTED, or the distribution rates it unimportant/negligible for its
// build. A known-exploited CVE is not demoted to routine by either:
// exploitation in the wild outranks a vendor's dispute, and a distribution's
// rating holds it below page instead (kevDistroDownrated).
func advisoryDownrated(f finding.Finding) (reason string, ok bool) {
	if f.KnownExploited {
		return "", false
	}
	if f.Metadata[finding.DisputedKey] == "true" {
		return "the CVE is DISPUTED — its vendor rejects that it is a vulnerability — so exposure does not make it urgent", true
	}
	if r := f.Metadata[finding.DistroSeverityKey]; negligibleDistroRating(r) {
		return "the distribution rates this CVE " + r + " for the package it ships, so exposure does not make it urgent", true
	}
	if reason, ok := informationalAdvisory(f); ok {
		return reason, true
	}
	return "", false
}

// informationalAdvisory reports a package advisory that is a notice, not a
// vulnerability: a distribution data notice (finding.DataNoticeKey, such as
// "tzdata - new timezone database"), or any package advisory rated info. The
// advisory's own severity carries the exploitability signal for a package, so
// an informational one is never urgent on exposure alone.
func informationalAdvisory(f finding.Finding) (reason string, ok bool) {
	if findingPurl(f) == "" && !isSupplyChainImage(f) {
		return "", false
	}
	if kind := f.Metadata[finding.DataNoticeKey]; kind != "" {
		return "the advisory is a " + kind + " notice, not a vulnerability, so exposure does not make it urgent", true
	}
	if f.Severity == finding.SeverityInfo {
		return "the advisory is informational (severity info), not a vulnerability, so exposure does not make it urgent", true
	}
	return "", false
}

// negligibleDistroRating reports a distribution rating that says the CVE is
// not a security issue in the build it ships (osv.negligibleRating).
func negligibleDistroRating(r string) bool {
	return r == "unimportant" || r == "negligible"
}

// kevDistroDownrated reports a known-exploited CVE whose distribution rates it
// unimportant or negligible. The policy is to trust the distribution's rating
// of its own build: the finding drops out of the page band, but it is not
// routine and does not resolve; it stays open and elevated. The rating is for
// the package the distribution rates, the source package in Debian and
// Ubuntu (openssh, not openssh-client), and the reason says so, naming who
// rated it and for what, so a person can check.
func kevDistroDownrated(f finding.Finding) (reason string, ok bool) {
	if !f.KnownExploited {
		return "", false
	}
	r := f.Metadata[finding.DistroSeverityKey]
	if !negligibleDistroRating(r) {
		return "", false
	}
	return "KEV, but " + ratingDistro(f) + " rates it " + r + " for " + ratedPackage(f), true
}

// ratedPackage names the package the rating is for: the rated source package
// when the advisory recorded it (finding.DistroRatedPackageKey), else the
// source package of the installed one, named from the purl.
func ratedPackage(f finding.Finding) string {
	if p := f.Metadata[finding.DistroRatedPackageKey]; p != "" {
		return "source package " + p
	}
	if p := installedPackage(f); p != "" {
		return "the source package of " + p
	}
	return "its source package (name not recorded)"
}

// findingPurl is the package URL a package finding is about: the resource of
// a supply-chain package finding, the "purl" metadata of a per-fleet vm_vuln
// copy.
func findingPurl(f finding.Finding) string {
	if isSupplyChainPackage(f) {
		return f.ResourceID
	}
	return f.Metadata["purl"]
}

// installedPackage names the installed package from the finding's purl
// ("pkg:deb/debian/openssh-client@…" → openssh-client); "" when there is none.
func installedPackage(f finding.Finding) string {
	p := findingPurl(f)
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if name, _, _ := strings.Cut(p, "@"); name != "" {
		return name
	}
	return ""
}

// ratingDistro names the distribution whose rating it is, from the purl's
// namespace ("pkg:deb/debian/…" → Debian); "the distribution" when the purl
// names none Vulngraph knows.
func ratingDistro(f finding.Finding) string {
	segs := strings.Split(strings.TrimPrefix(findingPurl(f), "pkg:"), "/")
	if len(segs) >= 3 {
		for _, fam := range distro.Families() {
			if strings.EqualFold(strings.ReplaceAll(fam.Name, " ", ""), segs[1]) {
				return fam.Name
			}
		}
	}
	return "the distribution"
}

// assessSupplyChainMustFix is supplyChainMustFix with the distribution's
// rating of a known-exploited CVE applied: an elevated verdict keeps its class
// and says why it is not higher (kevDistroDownrated).
func assessSupplyChainMustFix(ctx context.Context, f finding.Finding, scReach SupplyChainReachProvider, reach ReachProvider) (class, reason string) {
	class, reason = supplyChainMustFix(ctx, f, scReach, reach)
	if kev, ok := kevDistroDownrated(f); ok && class == MustFixElevated {
		return MustFixElevated, kev
	}
	return class, reason
}
