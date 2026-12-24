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
	return "", false
}

// negligibleDistroRating reports a distribution rating that says the CVE is
// not a security issue in the build it ships (osv.negligibleRating).
func negligibleDistroRating(r string) bool {
	return r == "unimportant" || r == "negligible"
}

// kevDistroDownrated reports a known-exploited CVE whose distribution rates it
// unimportant or negligible for the package it ships: an OpenSSH server CVE on
// openssh-client, which ships no server. The exploitation CISA saw was of the
// vulnerable code, and the distribution's own tracker says this package does
// not carry it in a form that matters, so the finding drops out of the page
// band. It is not routine and does not resolve: it stays open and elevated,
// and its reason names who rated it and for what, so a person can check.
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

// findingPurl is the package URL a package finding is about: the resource of
// a supply-chain package finding, the "purl" metadata of a per-fleet vm_vuln
// copy.
func findingPurl(f finding.Finding) string {
	if isSupplyChainPackage(f) {
		return f.ResourceID
	}
	return f.Metadata["purl"]
}

// ratedPackage names the installed package a distribution rating is for, from
// the finding's purl ("pkg:deb/debian/openssh-client@…" → openssh-client).
func ratedPackage(f finding.Finding) string {
	p := findingPurl(f)
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if name, _, _ := strings.Cut(p, "@"); name != "" {
		return name
	}
	return "this package"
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
