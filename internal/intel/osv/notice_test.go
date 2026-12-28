package osv

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The detail texts below are synthetic: USN texts are CC BY-SA, so none is
// kept. caRefresh is the one sentence dataNotices matches (its exact refresh
// wording, at a made-up bundle version); the others are removals and
// distrusts, alone or followed by that sentence, which must not qualify.
const (
	caRefresh     = "The ca-certificates package contained outdated CA certificates. This update refreshes the included certificates to those contained in the 9.99 version of the Mozilla certificate authority bundle."
	caDistrust    = "The Example Trust Services certificate authority was marked as distrusted. This update removes its CA certificates from the ca-certificates package."
	caCompromised = "This update removes the \"Example Root CA - X1\" CA certificate after an intermediate it signed was compromised.  In addition, " +
		"the ca-certificates package contained outdated CA certificates. This update refreshes the included certificates to those contained in the 9.99 version of the Mozilla certificate authority bundle."
	caPhaseOut = "This update removes the remaining Example CA certificates on a scheduled phase-out.  In addition, the ca-certificates package contained outdated CA certificates. " +
		"This update refreshes the included certificates to those contained in the 9.99 version of the Mozilla certificate authority bundle."
	caKeystore = "A fault in the keystore integration left CA certificates removed from the system bundle in the Java keystore. This update fixes it and resyncs the keystore with the system bundle."
	caExpired  = "The ca-certificates package contained an expired CA certificate. This update removes the \"Example Expired Root\" CA."
)

func TestHits_DataNoticesAreInformational(t *testing.T) {
	deb := Package{Ecosystem: "Debian:12", Name: "tzdata", Version: "2026b-0+deb12u1"}
	ubu := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "ca-certificates", Version: "20240203"}
	notice := func(id, summary, details string) []Vuln {
		return []Vuln{{ID: id, Summary: summary, Details: details, Severity: finding.SeverityMedium}}
	}
	tests := []struct {
		name       string
		pkg        Package
		vulns      []Vuln
		wantSev    finding.Severity
		wantNotice string
	}{
		{"debian timezone database", deb, notice("DLA-4867-1", "tzdata - new timezone database", ""), finding.SeverityInfo, "timezone database update"},
		{"debian release table", deb, notice("DLA-4138-1", "distro-info-data - database update", ""), finding.SeverityInfo, "release table update"},
		{"ubuntu bundle refresh", ubu, notice("USN-0000-11", "ca-certificates update", caRefresh), finding.SeverityInfo, "CA certificate bundle refresh"},
		{"ubuntu bundle refresh, wrapped", ubu, notice("USN-0000-11", "ca-certificates update", "The ca-certificates package contained outdated CA\ncertificates. This update refreshes the included certificates to those\ncontained in the 9.99 version of the Mozilla certificate authority bundle.\n"),
			finding.SeverityInfo, "CA certificate bundle refresh"},
		// A CA removed or distrusted is a security change, whatever the title.
		{"CA distrust", ubu, notice("USN-0000-12", "ca-certificates update", caDistrust), finding.SeverityMedium, ""},
		{"compromised intermediate, with a refresh", ubu, notice("USN-0000-13", "ca-certificates update", caCompromised), finding.SeverityMedium, ""},
		{"scheduled phase-out, with a refresh", ubu, notice("USN-0000-14", "ca-certificates update", caPhaseOut), finding.SeverityMedium, ""},
		{"keystore kept removed CAs", ubu, notice("USN-0000-15", "ca-certificates update", caKeystore), finding.SeverityMedium, ""},
		{"expired root removed", ubu, notice("USN-0000-16", "ca-certificates update", caExpired), finding.SeverityMedium, ""},
		{"ubuntu CA notice without details", ubu, notice("USN-0000-17", "ca-certificates update", ""), finding.SeverityMedium, ""},
		// Debian's CA notices carry no details to tell a refresh from a removal.
		{"debian CA notice", deb, notice("DLA-4726-1", "ca-certificates - CA certificates update", ""), finding.SeverityMedium, ""},
		{"a notice the vendor calls a security update", deb, notice("DLA-4845-1", "ca-certificates - security update", ""), finding.SeverityMedium, ""},
		{"distro-info-data security update", deb, notice("DLA-3935-1", "distro-info-data - security update", ""), finding.SeverityMedium, ""},
		{"a notice naming a CVE is a vulnerability", deb,
			[]Vuln{{ID: "DLA-1-1", Summary: "tzdata - new timezone database", Upstream: []string{"CVE-2026-0001"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a CVE alias counts as well", deb,
			[]Vuln{{ID: "DLA-2-1", Summary: "tzdata - new timezone database", Aliases: []string{"CVE-2026-0002"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a near-miss summary is not on the list", deb, notice("DLA-3-1", "tzdata - new timezone database and security fix", ""), finding.SeverityMedium, ""},
		{"any other package's notice keeps its severity", deb, notice("USN-0000-18", "util-linux vulnerability", ""), finding.SeverityMedium, ""},
		{"a malicious-package record is never a notice", deb,
			[]Vuln{{ID: "MAL-2026-1", Summary: "tzdata - new timezone database", Severity: resolveSeverity("MAL-2026-1", "", nil)}}, finding.SeverityCritical, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hits := Hits(tc.pkg, tc.vulns)
			require.Len(t, hits, 1)
			require.Equal(t, tc.wantSev, hits[0].Severity)
			require.Equal(t, tc.wantNotice, hits[0].DataNotice)
			if tc.wantNotice != "" {
				require.Equal(t, tc.wantNotice, hits[0].Metadata()[finding.DataNoticeKey])
			} else {
				require.NotContains(t, hits[0].Metadata(), finding.DataNoticeKey)
			}
		})
	}
}

// A check id two advisories share is a notice only when both are.
func TestHits_DataNoticeMergedWithAVulnerability(t *testing.T) {
	p := Package{Ecosystem: "Debian:12", Name: "tzdata", Version: "2026b-0+deb12u1"}
	notice := Vuln{ID: "DLA-9-1", Summary: "tzdata - new timezone database", Severity: finding.SeverityMedium}
	other := Vuln{ID: "DLA-9-1", Summary: "tzdata - security update", Severity: finding.SeverityMedium}
	for _, order := range [][]Vuln{{notice, other}, {other, notice}} {
		hits := Hits(p, order)
		require.Len(t, hits, 1)
		require.Empty(t, hits[0].DataNotice)
		require.Equal(t, finding.SeverityMedium, hits[0].Severity)
	}
}
