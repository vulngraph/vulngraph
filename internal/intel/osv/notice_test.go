package osv

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The detail texts below are Ubuntu's own (USN-6105-1, USN-5761-1,
// USN-8944-1, USN-9225-1, USN-9001-1, USN-4377-1).
const (
	caRefresh  = "The ca-certificates package contained outdated CA certificates. This update refreshes the included certificates to those contained in the 2.60 version of the Mozilla certificate authority bundle."
	caTrustCor = "Due to security concerns, the TrustCor certificate authority has been marked as distrusted in Mozilla's root store. This update removes the TrustCor CA certificates from the ca-certificates package."
	caEmSignG3 = "This update removes the \"emSign ECC Root CA - G3\" CA certificate due to intermediate CA certificates being compromised.  In addition, in Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, and Ubuntu 26.04 LTS, the ca-certificates package contained outdated CA certificates. This update refreshes the included certificates to those contained in the 2.82 version of the Mozilla certificate authority bundle."
	caPhaseOut = "This update removes the remaining emSign CA certificates per the scheduled phase-out by browser root programs.  In addition, the ca-certificates package contained outdated CA certificates. This update refreshes the included certificates to those contained in the 2.86 version of the Mozilla certificate authority bundle."
	caJKS      = "It was discovered that the ca-certificates JKS integration was not working properly, resulting in CA certificates removed from the system bundle not being removed from the JKS keystore. This update corrects the feature and resyncs the keystore with the system bundle."
	caExpired  = "The ca-certificates package contained an expired CA certificate that caused connectivity issues. This update removes the \"AddTrust External Root\" CA."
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
		{"ubuntu bundle refresh", ubu, notice("USN-6105-1", "ca-certificates update", caRefresh), finding.SeverityInfo, "CA certificate bundle refresh"},
		{"ubuntu bundle refresh, wrapped", ubu, notice("USN-6105-1", "ca-certificates update", "The ca-certificates package contained outdated CA\ncertificates. This update refreshes the included certificates to those\ncontained in the 2.60 version of the Mozilla certificate authority bundle.\n"),
			finding.SeverityInfo, "CA certificate bundle refresh"},
		// A CA removed or distrusted is a security change, whatever the title.
		{"TrustCor distrust", ubu, notice("USN-5761-1", "ca-certificates update", caTrustCor), finding.SeverityMedium, ""},
		{"compromised intermediate, with a refresh", ubu, notice("USN-8944-1", "ca-certificates update", caEmSignG3), finding.SeverityMedium, ""},
		{"scheduled phase-out, with a refresh", ubu, notice("USN-9225-1", "ca-certificates update", caPhaseOut), finding.SeverityMedium, ""},
		{"keystore kept removed CAs", ubu, notice("USN-9001-1", "ca-certificates update", caJKS), finding.SeverityMedium, ""},
		{"expired root removed", ubu, notice("USN-4377-1", "ca-certificates update", caExpired), finding.SeverityMedium, ""},
		{"ubuntu CA notice without details", ubu, notice("USN-1-1", "ca-certificates update", ""), finding.SeverityMedium, ""},
		// Debian's CA notices carry no details to tell a refresh from a removal.
		{"debian CA notice", deb, notice("DLA-4726-1", "ca-certificates - CA certificates update", ""), finding.SeverityMedium, ""},
		{"a notice the vendor calls a security update", deb, notice("DLA-4845-1", "ca-certificates - security update", ""), finding.SeverityMedium, ""},
		{"distro-info-data security update", deb, notice("DLA-3935-1", "distro-info-data - security update", ""), finding.SeverityMedium, ""},
		{"a notice naming a CVE is a vulnerability", deb,
			[]Vuln{{ID: "DLA-1-1", Summary: "tzdata - new timezone database", Upstream: []string{"CVE-2026-0001"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a CVE alias counts as well", deb,
			[]Vuln{{ID: "DLA-2-1", Summary: "tzdata - new timezone database", Aliases: []string{"CVE-2026-0002"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a near-miss summary is not on the list", deb, notice("DLA-3-1", "tzdata - new timezone database and security fix", ""), finding.SeverityMedium, ""},
		{"any other package's notice keeps its severity", deb, notice("USN-8091-1", "util-linux vulnerability", ""), finding.SeverityMedium, ""},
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
