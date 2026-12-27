package osv

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func entryNames(entries []affectedPkg) []string {
	var out []string
	for _, a := range entries {
		out = append(out, a.Package.Ecosystem+"/"+a.Package.Name)
	}
	return out
}

func TestKeepAffected(t *testing.T) {
	const jammy, noble = "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS"
	for _, tc := range []struct {
		name     string
		affected []affectedPkg
		askers   []Package
		want     []string
	}{
		{
			name:     "only the asked package's entry in its release",
			affected: []affectedPkg{entry(jammy, "linux", "5.15.0-1"), entry(noble, "linux", "6.8.0-1"), entry(jammy, "linux-aws", "5.15.0-1001")},
			askers:   []Package{{Ecosystem: jammy, Name: "linux", Version: "5.15.0-2"}},
			want:     []string{jammy + "/linux"},
		},
		{
			name:     "another source's entry listing the asked version is kept (shippedUnder)",
			affected: []affectedPkg{entry(noble, "linux-aws", "6.8.0-1"), entry(noble, "linux-aws-7.0", "7.0.0-1021.22~24.04.1"), entry(noble, "linux-gcp", "6.8.0-2")},
			askers:   []Package{{Ecosystem: noble, Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"}},
			want:     []string{noble + "/linux-aws", noble + "/linux-aws-7.0"},
		},
		{
			name:     "a binNMU suffix is matched without it",
			affected: []affectedPkg{entry("Debian:12", "glibc", "2.36-9"), entry("Debian:12", "other", "2.36-9+deb12u4")},
			askers:   []Package{{Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9+deb12u4+b1"}},
			want:     []string{"Debian:12/glibc", "Debian:12/other"},
		},
		{
			name:     "another release listing the version is dropped",
			affected: []affectedPkg{entry(jammy, "curl", "8.5.0-2"), entry(noble, "libcurl", "8.5.0-2")},
			askers:   []Package{{Ecosystem: jammy, Name: "curl", Version: "8.5.0-2"}},
			want:     []string{jammy + "/curl"},
		},
		{
			name:     "PyPI names compare normalised",
			affected: []affectedPkg{entry("PyPI", "Foo_Bar"), entry("PyPI", "baz")},
			askers:   []Package{{Ecosystem: "PyPI", Name: "foo-bar", Version: "1.0"}},
			want:     []string{"PyPI/Foo_Bar"},
		},
		{
			name: "Red Hat keeps the host's streams, not another release's",
			affected: []affectedPkg{
				entry("Red Hat:enterprise_linux:9::baseos", "openssl"),
				entry("Red Hat:enterprise_linux:10.0", "openssl"),
				entry("Red Hat:enterprise_linux:9::appstream", "openssl-devel"),
			},
			askers: []Package{{Ecosystem: "Red Hat:9", Name: "openssl", Version: "1:3.0.7-24.el9"}},
			want:   []string{"Red Hat:enterprise_linux:9::baseos/openssl"},
		},
		{
			name: "SUSE keeps the service pack's products",
			affected: []affectedPkg{
				entry("SUSE:Linux Enterprise Module for Basesystem 15 SP5", "openssl-3"),
				entry("SUSE:Linux Enterprise Server 15 SP4-LTSS", "openssl-3"),
				entry("openSUSE:Leap 15.5", "openssl-3"),
			},
			askers: []Package{{Ecosystem: "SUSE:15.5", Name: "openssl-3", Version: "3.0.8"}},
			want:   []string{"SUSE:Linux Enterprise Module for Basesystem 15 SP5/openssl-3"},
		},
		{
			name:     "several askers keep the union",
			affected: []affectedPkg{entry("npm", "a"), entry("npm", "b"), entry("npm", "c")},
			askers:   []Package{{Ecosystem: "npm", Name: "a", Version: "1"}, {Ecosystem: "npm", Name: "c", Version: "1"}},
			want:     []string{"npm/a", "npm/c"},
		},
		{
			name:     "no asker reads anything",
			affected: []affectedPkg{entry("npm", "a")},
			askers:   []Package{{Ecosystem: "npm", Name: "z", Version: "1"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, entryNames(keepAffected(tc.affected, tc.askers)))
		})
	}
}

// Every affected[] reader answers the same on the kept entries as on the
// whole record, for each asker.
func TestKeepAffected_AnswersAsTheWholeRecord(t *testing.T) {
	const noble = "Ubuntu:24.04:LTS"
	fixed := func(a affectedPkg, intro, fix string) affectedPkg {
		a.Ranges = append(a.Ranges, struct {
			Type   string       `json:"type"`
			Events []rangeEvent `json:"events"`
		}{Type: "ECOSYSTEM", Events: []rangeEvent{{Introduced: intro}, {Fixed: fix}}})
		return a
	}
	aws := fixed(entry(noble, "linux-aws", "6.8.0-1001.1", "6.8.0-1002.2"), "0", "6.8.0-1009.9")
	aws.EcosystemSpecific.Urgency = "medium"
	full := Vuln{ID: "UBUNTU-CVE-2026-0001", Upstream: []string{"CVE-2026-0001"}, affected: []affectedPkg{
		aws,
		fixed(entry(noble, "linux-aws-7.0", "7.0.0-1021.22~24.04.1"), "0", "7.0.0-1030.1"),
		fixed(entry(noble, "linux-gcp", "6.8.0-1003.1"), "0", "6.8.0-1010.1"),
		fixed(entry(noble, "linux-aws-hwe", "6.8.0-1005.5"), "0", "6.8.0-1009.9"),
		fixed(entry("Ubuntu:22.04:LTS", "linux-aws", "5.15.0-1001.1"), "0", "5.15.0-1099.1"),
		fixed(entry("Red Hat:enterprise_linux:9::baseos", "kernel"), "0", "5.14.0-500.el9"),
	}}
	askers := []Package{
		{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1002.2"},
		{Ecosystem: noble, Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"},
		// Inside linux-aws's span, but linux-aws-hwe ships it: not linux-aws's.
		{Ecosystem: noble, Name: "linux-aws", Version: "6.8.0-1005.5"},
		{Ecosystem: noble, Name: "linux-gcp", Version: "6.8.0-1003.1"},
		{Ecosystem: "Red Hat:9", Name: "kernel", Version: "5.14.0-400.el9"},
	}
	trimmed := full
	trimmed.affected = keepAffected(full.affected, askers)
	require.Less(t, len(trimmed.affected), len(full.affected), "the other release's entry is dropped")
	for _, p := range askers {
		require.Equal(t, full.affectsPackage(p), trimmed.affectsPackage(p), p)
		require.Equal(t, full.FixedVersion(p), trimmed.FixedVersion(p), p)
		require.Equal(t, full.distroRating(p), trimmed.distroRating(p), p)
		require.Equal(t, full.shippedUnder(p), trimmed.shippedUnder(p), p)
	}
}
