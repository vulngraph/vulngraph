package osv

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// A reduced record holds no affected[] or severity[] and answers the three
// per-package questions for its package exactly as the whole record does.
func TestReducedFor_AnswersAsTheWholeRecord(t *testing.T) {
	const jammy, noble = "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS"
	fixed := func(a affectedPkg, intro, fix string) affectedPkg {
		a.Ranges = append(a.Ranges, struct {
			Type   string       `json:"type"`
			Repo   string       `json:"repo"`
			Events []rangeEvent `json:"events"`
		}{Type: "ECOSYSTEM", Events: []rangeEvent{{Introduced: intro}, {Fixed: fix}}})
		return a
	}
	aws := fixed(entry(noble, "linux-aws", "6.8.0-1001.1", "6.8.0-1002.2"), "0", "6.8.0-1009.9")
	aws.EcosystemSpecific.Urgency = "medium"
	kernel := Vuln{ID: "UBUNTU-CVE-2026-0001", Upstream: []string{"CVE-2026-0001"},
		scores: []severity{{Type: "Ubuntu", Score: "high"}}, affected: []affectedPkg{
			aws,
			fixed(entry(noble, "linux-aws-7.0", "7.0.0-1021.22~24.04.1"), "0", "7.0.0-1030.1"),
			fixed(entry(noble, "linux-gcp", "6.8.0-1003.1"), "0", "6.8.0-1010.1"),
			fixed(entry(noble, "linux-aws-hwe", "6.8.0-1005.5"), "0", "6.8.0-1009.9"),
			fixed(entry(jammy, "linux-aws", "5.15.0-1001.1"), "0", "5.15.0-1099.1"),
		}}
	rhel := Vuln{ID: "RHSA-2026:0001", affected: []affectedPkg{
		fixed(entry("Red Hat:enterprise_linux:9::baseos", "openssl"), "0", "1:3.0.7-27.el9"),
		fixed(entry("Red Hat:enterprise_linux:10.0", "openssl"), "0", "1:3.2.2-16.el10"),
	}}
	suse := Vuln{ID: "SUSE-SU-2026:0001-1", affected: []affectedPkg{
		fixed(entry("SUSE:Linux Enterprise Module for Basesystem 15 SP5", "openssl-3"), "0", "3.0.8-150500.5.8.1"),
		fixed(entry("SUSE:Linux Enterprise Server 15 SP4-LTSS", "openssl-3"), "0", "3.0.8-150400.4.30.1"),
	}}
	pypi := Vuln{ID: "PYSEC-2026-0001", affected: []affectedPkg{
		{Package: struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		}{"PyPI", "Foo_Bar"}, Versions: []string{"1.0"}},
	}}
	debian := Vuln{ID: "DEBIAN-CVE-2026-0001", affected: []affectedPkg{
		fixed(entry("Debian:12", "glibc", "2.36-9"), "0", "2.36-9+deb12u4"),
		entry("Debian:12", "other", "2.36-9+deb12u4"),
	}}
	for _, tc := range []struct {
		name string
		v    Vuln
		p    Package
	}{
		{"own entry, rating from the entry", kernel, Package{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1002.2"}},
		{"another source ships the version", kernel, Package{Ecosystem: noble, Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"}},
		{"inside the span, shipped by another source", kernel, Package{Ecosystem: noble, Name: "linux-aws-hwe", Version: "6.8.0-1005.5"}},
		{"rating from severity[]", kernel, Package{Ecosystem: noble, Name: "linux-gcp", Version: "6.8.0-1003.1"}},
		{"Red Hat stream", rhel, Package{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1:3.0.7-24.el9"}},
		{"SUSE service pack", suse, Package{Ecosystem: "SUSE:15.5", Name: "openssl-3", Version: "3.0.8-150500.5.1"}},
		{"PyPI normalised name", pypi, Package{Ecosystem: "PyPI", Name: "foo-bar", Version: "1.0"}},
		{"binNMU version", debian, Package{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9+deb12u4+b1"}},
		{"not named at all", rhel, Package{Ecosystem: "npm", Name: "z", Version: "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.v.reducedFor(&tc.p)
			require.Nil(t, r.affected, "affected[] is dropped")
			require.Nil(t, r.scores, "severity[] is dropped")
			require.Equal(t, tc.v.FixedVersion(tc.p), r.FixedVersion(tc.p))
			require.Equal(t, tc.v.distroRating(tc.p), r.distroRating(tc.p))
			require.Equal(t, tc.v.shippedUnder(tc.p), r.shippedUnder(tc.p))
		})
	}
}

// A reduction answers only for the package it was reduced for: asked about
// another, it has nothing to say.
func TestReducedFor_AnswersNothingForAnotherPackage(t *testing.T) {
	const noble = "Ubuntu:24.04:LTS"
	rec := entry(noble, "linux-aws", "6.8.0-1001.1", "6.8.0-1002.2")
	rec.Ranges = append(rec.Ranges, struct {
		Type   string       `json:"type"`
		Repo   string       `json:"repo"`
		Events []rangeEvent `json:"events"`
	}{Type: "ECOSYSTEM", Events: []rangeEvent{{Introduced: "0"}, {Fixed: "6.8.0-1009.9"}}})
	rec.EcosystemSpecific.Urgency = "medium"
	own := Package{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1002.2"}
	other := Package{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1001.1"}
	r := Vuln{ID: "UBUNTU-CVE-2026-0001", affected: []affectedPkg{rec}}.reducedFor(&own)
	require.Equal(t, "6.8.0-1009.9", r.FixedVersion(own))
	require.Equal(t, "medium", r.distroRating(own))
	require.True(t, r.shippedUnder(own))
	require.Empty(t, r.FixedVersion(other))
	require.Empty(t, r.distroRating(other))
	require.False(t, r.shippedUnder(other))
}

func TestPairBytesCoversTheStruct(t *testing.T) {
	require.LessOrEqual(t, int64(unsafe.Sizeof(Vuln{})), int64(vulnStructBytes))
}
