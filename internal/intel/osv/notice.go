package osv

import (
	"regexp"
	"strings"
)

// dataNotice is one notice type: an advisory summary, matched exactly, and,
// where the summary alone does not decide it, the whole details text it must
// match too.
type dataNotice struct {
	kind    string
	details *regexp.Regexp // nil: the summary decides
}

// dataNotices are the distribution notices that announce new reference data
// rather than a fix: Debian's "tzdata - new timezone database" and
// "distro-info-data - database update" notices, and Ubuntu's "ca-certificates
// update" when it only refreshes the bundle to a newer Mozilla release.
//
// A CA notice that removes or distrusts a certificate (TrustCor, emSign, a
// compromised intermediate, a keystore that kept removed CAs) is security
// relevant and keeps its severity: Ubuntu titles those "ca-certificates update"
// too, so only the exact refresh wording qualifies. Debian's CA notices
// ("ca-certificates - CA certificates update") carry no details to tell a
// refresh from a removal, so they are not on the list. Matched only on a
// notice naming no CVE.
var dataNotices = map[string]dataNotice{
	"tzdata - new timezone database":     {kind: "timezone database update"},
	"distro-info-data - database update": {kind: "release table update"},
	"ca-certificates update": {kind: "CA certificate bundle refresh",
		details: regexp.MustCompile(`^The ca-certificates package contained outdated CA certificates\. This update refreshes the included certificates to those contained in the [0-9]+(?:\.[0-9]+)* version of the Mozilla certificate authority bundle\.$`)},
}

// dataNotice is the notice type of an advisory that is a data notice, "" for
// any other: one naming a CVE, a malicious-package record, a summary not in
// dataNotices, or details its entry does not allow.
func (v Vuln) dataNotice() string {
	if IsMalicious(v.ID) || len(cveIDs(v.Aliases, v.Upstream)) > 0 {
		return ""
	}
	n, ok := dataNotices[v.Summary]
	if !ok || n.details != nil && !n.details.MatchString(strings.Join(strings.Fields(v.Details), " ")) {
		return ""
	}
	return n.kind
}
