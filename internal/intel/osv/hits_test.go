package osv

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Distro advisories bundle CVEs: DSA-5611-1 fixes three glibc CVEs, and OSV
// answers a glibc query with it AND the per-CVE DEBIAN-CVE-2023-6246 record
// (both recorded from api.osv.dev, trimmed to the Debian 12 entry). One finding
// per CVE, merged across the two advisories, whatever order they arrive in.
func TestHits_OnePerCVEAcrossDistroAdvisories(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"Debian:12/glibc@2.36-9": {"DSA-5611-1", "DEBIAN-CVE-2023-6246"}},
		records: map[string]string{
			"DSA-5611-1":           fixture(t, "DSA-5611-1.json"),
			"DEBIAN-CVE-2023-6246": fixture(t, "DEBIAN-CVE-2023-6246.json"),
		},
	}
	glibc := Package{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9"}
	got, incomplete, err := newTestClient(f.server(t)).Query(context.Background(), []Package{glibc})
	require.NoError(t, err)
	require.Empty(t, incomplete)
	require.Len(t, got[glibc], 2)

	for _, order := range [][]Vuln{got[glibc], {got[glibc][1], got[glibc][0]}} {
		hits := Hits(glibc, order)
		var checks []string
		for _, h := range hits {
			checks = append(checks, h.CheckID)
		}
		require.Equal(t, []string{"CVE-2023-6246", "CVE-2023-6779", "CVE-2023-6780"}, checks,
			"the DSA's upstream also lists DEBIAN-CVE-* ids, which are not check ids")

		first := hits[0]
		require.Equal(t, "DEBIAN-CVE-2023-6246", first.Vuln.ID, "the per-CVE record is the more specific")
		require.Equal(t, []string{"DEBIAN-CVE-2023-6246", "DSA-5611-1"}, first.Advisories)
		require.Equal(t, "DSA-5611-1", hits[1].Vuln.ID)
		require.Equal(t, "2.36-9+deb12u4", hits[1].FixedVersion(glibc))

		title, description := hits[1].Describe("glibc")
		require.Equal(t, "CVE-2023-6779 in glibc (DSA-5611-1)", title)
		require.Contains(t, description, "DSA-5611-1 also fixes: CVE-2023-6246, CVE-2023-6779, CVE-2023-6780.")
	}
}

// USN-0000-1 bundles four openssl CVEs (a synthetic notice in the recorded
// USN shape, one Ubuntu 22.04 entry).
func TestHits_UbuntuNotice(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"Ubuntu:22.04:LTS/openssl@3.0.2-0ubuntu1.10": {"USN-0000-1"}},
		records:    map[string]string{"USN-0000-1": fixture(t, "USN-0000-1.json")},
	}
	openssl := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl", Version: "3.0.2-0ubuntu1.10"}
	got, _, err := newTestClient(f.server(t)).Query(context.Background(), []Package{openssl})
	require.NoError(t, err)
	require.Len(t, Hits(openssl, got[openssl]), 4)
	require.Equal(t, "CVE-0000-0011", got[openssl][0].CVE(openssl), "CVE() is still the first, for a MAL-* alias")
}

func TestCheckIDs(t *testing.T) {
	npm := Package{Ecosystem: "npm", Name: "x", Version: "1"}
	rhel := Package{Ecosystem: "Red Hat:9", Name: "x", Version: "1"}
	golang := Package{Ecosystem: "Go", Name: "github.com/andybalholm/brotli", Version: "1.2.2"}
	debian := Package{Ecosystem: "Debian:13", Name: "brotli", Version: "1.1.0-2"}
	tests := []struct {
		name string
		p    Package
		v    Vuln
		want []string
	}{
		{"GHSA with one CVE alias", npm, Vuln{ID: "GHSA-x", Aliases: []string{"CVE-2021-23337"}}, []string{"CVE-2021-23337"}},
		{"no CVE: the advisory id", npm, Vuln{ID: "GHSA-y"}, []string{"GHSA-y"}},
		{"malicious keeps its own id", npm, Vuln{ID: "MAL-2025-41443", Aliases: []string{"CVE-2025-10894"}}, []string{"MAL-2025-41443"}},
		{"distro: aliases then upstream, no repeats", rhel, Vuln{ID: "RHSA-1", Aliases: []string{"CVE-1"}, Upstream: []string{"CVE-2", "CVE-1"}}, []string{"CVE-1", "CVE-2"}},
		// A distribution repackages the upstream code: its upstream CVE is this
		// package's vulnerability.
		{"distro upstream is identity", debian, Vuln{ID: "DEBIAN-CVE-2026-111497", Upstream: []string{"CVE-2026-111497"}}, []string{"CVE-2026-111497"}},
		// A language-ecosystem port links a different implementation's CVE as
		// upstream: the finding keeps its own advisory id, so KEV and EPSS for
		// the C library do not land on the Go port.
		{"language upstream is not identity", golang, Vuln{ID: "GO-2026-9999", Upstream: []string{"CVE-2026-111497"}}, []string{"GO-2026-9999"}},
		// Fail safe: an ecosystem not known to be a language registry keeps its
		// upstream CVE, so a distribution no list names yet still matches KEV.
		{"unknown ecosystem keeps upstream", Package{Ecosystem: "Photon OS:5.0", Name: "brotli"},
			Vuln{ID: "PHSA-2026-1", Upstream: []string{"CVE-2026-111497"}}, []string{"CVE-2026-111497"}},
		{"unlisted distro keeps upstream", Package{Ecosystem: "Azure Linux:3", Name: "brotli"},
			Vuln{ID: "AZL-1", Upstream: []string{"CVE-2026-111497"}}, []string{"CVE-2026-111497"}},
		{"qualified language ecosystem drops upstream", Package{Ecosystem: "Maven:central", Name: "x"},
			Vuln{ID: "GHSA-z", Upstream: []string{"CVE-2026-111497"}}, []string{"GHSA-z"}},
		{"language alias is still identity", golang, Vuln{ID: "GO-2026-9999", Aliases: []string{"CVE-2026-2"}, Upstream: []string{"CVE-2026-111497"}}, []string{"CVE-2026-2"}},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, tt.v.CheckIDs(tt.p), tt.name)
	}
}

// An upstream CVE that is not identity stays visible as context: in the
// description and in metadata, never under the "cve" key KEV and EPSS read.
func TestHits_LanguageUpstreamIsRelatedContext(t *testing.T) {
	golang := Package{Ecosystem: "Go", Name: "github.com/andybalholm/brotli", Version: "1.2.2"}
	hits := Hits(golang, []Vuln{{ID: "GO-2026-9999", Summary: "Excessive allocation", Details: "A DoS.", Upstream: []string{"CVE-2026-111497"}}})
	require.Len(t, hits, 1)
	h := hits[0]
	require.Equal(t, "GO-2026-9999", h.CheckID)
	require.Equal(t, []string{"CVE-2026-111497"}, h.RelatedCVEs)
	_, description := h.Describe(golang.Name)
	require.Contains(t, description, "Related upstream CVE (a different implementation's vulnerability): CVE-2026-111497.")
	meta := h.Metadata()
	require.Equal(t, "CVE-2026-111497", meta[finding.RelatedCVEsKey])
	require.NotContains(t, meta, "cve")

	debian := Package{Ecosystem: "Debian:13", Name: "brotli", Version: "1.1.0-2"}
	hits = Hits(debian, []Vuln{{ID: "DEBIAN-CVE-2026-111497", Upstream: []string{"CVE-2026-111497"}}})
	require.Equal(t, "CVE-2026-111497", hits[0].CheckID)
	require.Empty(t, hits[0].RelatedCVEs)
}

func TestHits_HighestSeverityWins(t *testing.T) {
	hits := Hits(Package{Ecosystem: "Debian:12", Name: "x"}, []Vuln{
		{ID: "DSA-1", Upstream: []string{"CVE-1", "CVE-2"}, Severity: finding.SeverityCritical},
		{ID: "DEBIAN-CVE-1", Upstream: []string{"CVE-1"}, Severity: finding.SeverityLow},
	})
	require.Len(t, hits, 2)
	require.Equal(t, finding.SeverityCritical, hits[0].Severity)
	require.Equal(t, "DEBIAN-CVE-1", hits[0].Vuln.ID)
	require.Equal(t, "DEBIAN-CVE-1,DSA-1", hits[0].Advisory())
}

// A distribution's own rating decides a distro finding's severity, from the
// real record shapes (api.osv.dev, trimmed to one release): Debian's per-package
// affected[].ecosystem_specific.urgency, Ubuntu's severity[] entry of type
// "Ubuntu". NVD's view stays as RecordSeverity.
func TestHits_DistroRatingDecidesSeverity(t *testing.T) {
	tests := []struct {
		name       string
		pkg        Package
		records    []string
		wantSev    finding.Severity
		wantRecord finding.Severity
		wantRating string
		disputed   bool
	}{
		// NVD 9.8; Debian: "unimportant" (upstream calls it a non-security bug).
		{"debian unimportant caps a critical", Package{Ecosystem: "Debian:13", Name: "glibc", Version: "2.41-12+deb13u3"},
			[]string{"DEBIAN-CVE-2019-1010022"}, finding.SeverityLow, finding.SeverityCritical, "unimportant", false},
		// NVD 7.5; Ubuntu: negligible (a synthetic record in the UBUNTU-CVE shape).
		{"ubuntu negligible caps a high", Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "krb5", Version: "1.19.2-2ubuntu0.13"},
			[]string{"UBUNTU-CVE-0000-0001"}, finding.SeverityLow, finding.SeverityHigh, "negligible", false},
		// One record, two urgencies in one release: gcc-11 unimportant, gcc-12
		// "not yet assigned" (no rating, so the vector stands). Both DISPUTED.
		{"urgency is per package: gcc-11", Package{Ecosystem: "Debian:12", Name: "gcc-11", Version: "11.3.0-12"},
			[]string{"DEBIAN-CVE-2023-4039"}, finding.SeverityLow, finding.SeverityMedium, "unimportant", true},
		{"urgency is per package: gcc-12", Package{Ecosystem: "Debian:12", Name: "gcc-12", Version: "12.2.0-14"},
			[]string{"DEBIAN-CVE-2023-4039"}, finding.SeverityMedium, finding.SeverityMedium, "", true},
		// "not yet assigned" plus the DSA bundle: no rating, highest vector.
		{"not yet assigned keeps the vector", Package{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9"},
			[]string{"DSA-5611-1", "DEBIAN-CVE-2023-6246"}, finding.SeverityHigh, finding.SeverityHigh, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeOSV{vulnsByPkg: map[string][]string{tt.pkg.Ecosystem + "/" + tt.pkg.Name + "@" + tt.pkg.Version: tt.records}, records: map[string]string{}}
			for _, id := range tt.records {
				f.records[id] = fixture(t, id+".json")
			}
			got, incomplete, err := newTestClient(f.server(t)).Query(context.Background(), []Package{tt.pkg})
			require.NoError(t, err)
			require.Empty(t, incomplete)
			var h Hit
			for _, hit := range Hits(tt.pkg, got[tt.pkg]) {
				if hit.CheckID == strings.TrimPrefix(strings.TrimPrefix(tt.records[len(tt.records)-1], "DEBIAN-"), "UBUNTU-") {
					h = hit
				}
			}
			require.NotEmpty(t, h.CheckID)
			require.Equal(t, tt.wantSev, h.Severity)
			require.Equal(t, tt.wantRecord, h.RecordSeverity)
			require.Equal(t, tt.wantRating, h.DistroRating)
			require.Equal(t, tt.disputed, h.Disputed)

			meta := h.Metadata()
			require.Equal(t, tt.wantRating, meta[finding.DistroSeverityKey])
			if tt.wantRating != "" {
				require.Equal(t, string(tt.wantRecord), meta[finding.RecordSeverityKey], "NVD's view stays visible")
				require.Equal(t, tt.pkg.Name, meta[finding.DistroRatedPackageKey], "the rating names the package it is for")
			} else {
				require.NotContains(t, meta, finding.RecordSeverityKey)
				require.NotContains(t, meta, finding.DistroRatedPackageKey)
			}
			require.Equal(t, tt.disputed, meta[finding.DisputedKey] == "true")
		})
	}
}

// The USN bundle carries no priority and defaults to medium; it must not
// outvote the per-CVE record's negligible. A language package never reads a
// distribution rating, whatever its record carries.
func TestHits_DistroRatingMergeAndScope(t *testing.T) {
	ubuntu := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "krb5", Version: "1"}
	hits := Hits(ubuntu, []Vuln{
		{ID: "USN-1", Upstream: []string{"CVE-1", "CVE-2"}, Severity: finding.SeverityMedium},
		{ID: "UBUNTU-CVE-1", Upstream: []string{"CVE-1"}, Severity: finding.SeverityHigh, scores: []severity{{Type: "Ubuntu", Score: "negligible"}}},
	})
	require.Len(t, hits, 2)
	require.Equal(t, finding.SeverityLow, hits[0].Severity)
	require.Equal(t, finding.SeverityHigh, hits[0].RecordSeverity)
	require.Equal(t, finding.SeverityMedium, hits[1].Severity, "CVE-2 has no rating")

	npm := Package{Ecosystem: "npm", Name: "x", Version: "1"}
	hits = Hits(npm, []Vuln{{ID: "GHSA-1", Aliases: []string{"CVE-3"}, Severity: finding.SeverityHigh, scores: []severity{{Type: "Ubuntu", Score: "negligible"}}}})
	require.Equal(t, finding.SeverityHigh, hits[0].Severity)
	require.Empty(t, hits[0].DistroRating)
}

func TestNormaliseRating(t *testing.T) {
	for raw, want := range map[string]string{
		"unimportant": "unimportant", "Negligible": "negligible", "low*": "low", "medium**": "medium",
		"high": "high", "critical": "critical", "not yet assigned": "", "untriaged": "", "end-of-life": "", "": "",
	} {
		require.Equal(t, want, normaliseRating(raw), raw)
	}
}

func TestRatedSeverity(t *testing.T) {
	require.Equal(t, finding.SeverityLow, ratedSeverity("unimportant", finding.SeverityCritical))
	require.Equal(t, finding.SeverityInfo, ratedSeverity("negligible", finding.SeverityInfo), "a cap never raises")
	require.Equal(t, finding.SeverityHigh, ratedSeverity("high", finding.SeverityLow), "a real rating replaces the vector")
}

func TestIsDisputed(t *testing.T) {
	for text, want := range map[string]bool{
		"** DISPUTED ** GNU Libc current is affected by": true,
		"**DISPUTED**A failure in the -fstack-protector": true,
		"  ** DISPUTED **":                       true,
		"A flaw that was DISPUTED by the vendor": false,
		"** REJECT ** not a vulnerability":       false,
		"":                                       false,
	} {
		require.Equal(t, want, isDisputed(text), text)
	}
}

// A hit merging two advisories recommends a fix only when both name the same
// one: when they disagree no exact release is claimed, whether the records
// are whole or reduced to the package's answer.
func TestHit_FixedVersionNeedsEveryMergedAdvisoryToAgree(t *testing.T) {
	glibc := Package{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9"}
	fixedAt := func(id, fix string) Vuln {
		a := entry("Debian:12", "glibc")
		a.Ranges = append(a.Ranges, struct {
			Type   string       `json:"type"`
			Repo   string       `json:"repo"`
			Events []rangeEvent `json:"events"`
		}{Type: "ECOSYSTEM", Events: []rangeEvent{{Introduced: "0"}, {Fixed: fix}}})
		return Vuln{ID: id, Aliases: []string{"CVE-2026-0001"}, affected: []affectedPkg{a}}
	}
	for _, tc := range []struct {
		name  string
		vulns []Vuln
		want  string
	}{
		{"agree", []Vuln{fixedAt("DSA-0001-1", "2.36-9+deb12u4"), fixedAt("DEBIAN-CVE-2026-0001", "2.36-9+deb12u4")}, "2.36-9+deb12u4"},
		{"disagree", []Vuln{fixedAt("DSA-0001-1", "2.36-9+deb12u4"), fixedAt("DEBIAN-CVE-2026-0001", "2.36-9+deb12u7")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := Hits(glibc, tc.vulns)
			require.Len(t, hits, 1, "one check id, two advisories")
			require.Equal(t, tc.want, hits[0].FixedVersion(glibc))

			reduced := make([]Vuln, len(tc.vulns))
			for i, v := range tc.vulns {
				reduced[i] = v.reducedFor(&glibc)
			}
			require.Equal(t, tc.want, Hits(glibc, reduced)[0].FixedVersion(glibc), "reduced")
		})
	}
}

func TestCommitHitsKeepUpstreamAsContext(t *testing.T) {
	v := Vuln{ID: "CVE-2099-1111", Upstream: []string{"CVE-2098-9999"}}
	hits := Hits(Package{}, []Vuln{v})
	require.Len(t, hits, 1)
	require.Equal(t, "CVE-2099-1111", hits[0].CheckID)
	require.Equal(t, []string{"CVE-2098-9999"}, hits[0].RelatedCVEs)
}
