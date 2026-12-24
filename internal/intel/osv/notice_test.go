package osv

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestHits_DataNoticesAreInformational(t *testing.T) {
	deb := Package{Ecosystem: "Debian:12", Name: "tzdata", Version: "2026b-0+deb12u1"}
	ubu := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "ca-certificates", Version: "20240203"}
	tests := []struct {
		name       string
		pkg        Package
		vulns      []Vuln
		wantSev    finding.Severity
		wantNotice string
	}{
		{"debian timezone database", deb, []Vuln{{ID: "DLA-4867-1", Summary: "tzdata - new timezone database", Severity: finding.SeverityMedium}},
			finding.SeverityInfo, "timezone database update"},
		{"debian CA bundle", deb, []Vuln{{ID: "DSA-6000-1", Summary: "ca-certificates - CA certificates update", Severity: finding.SeverityMedium}},
			finding.SeverityInfo, "CA certificate bundle update"},
		{"ubuntu CA bundle", ubu, []Vuln{{ID: "USN-9225-1", Summary: "ca-certificates update", Severity: finding.SeverityMedium}},
			finding.SeverityInfo, "CA certificate bundle update"},
		{"debian release table", deb, []Vuln{{ID: "DLA-4000-1", Summary: "distro-info-data - database update", Severity: finding.SeverityMedium}},
			finding.SeverityInfo, "release table update"},
		{"a notice the vendor calls a security update keeps its severity", deb,
			[]Vuln{{ID: "DLA-4845-1", Summary: "ca-certificates - security update", Severity: finding.SeverityMedium}}, finding.SeverityMedium, ""},
		{"a notice naming a CVE is a vulnerability", deb,
			[]Vuln{{ID: "DLA-1-1", Summary: "tzdata - new timezone database", Upstream: []string{"CVE-2026-0001"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a CVE alias counts as well", deb,
			[]Vuln{{ID: "DLA-2-1", Summary: "tzdata - new timezone database", Aliases: []string{"CVE-2026-0002"}, Severity: finding.SeverityHigh}}, finding.SeverityHigh, ""},
		{"a near-miss summary is not on the list", deb,
			[]Vuln{{ID: "DLA-3-1", Summary: "tzdata - new timezone database and security fix", Severity: finding.SeverityMedium}}, finding.SeverityMedium, ""},
		{"any other package's notice keeps its severity", deb,
			[]Vuln{{ID: "USN-8091-1", Summary: "util-linux vulnerability", Severity: finding.SeverityMedium}}, finding.SeverityMedium, ""},
		{"a malicious-package record is never a notice", deb,
			[]Vuln{{ID: "MAL-2026-1", Summary: "tzdata - new timezone database"}}, finding.SeverityCritical, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.vulns {
				if IsMalicious(tc.vulns[i].ID) {
					tc.vulns[i].Severity = resolveSeverity(tc.vulns[i].ID, "", nil)
				}
			}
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
