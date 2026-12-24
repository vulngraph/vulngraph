package osv

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func entry(ecosystem, name string, versions ...string) affectedPkg {
	var a affectedPkg
	a.Package.Ecosystem, a.Package.Name = ecosystem, name
	a.Versions = versions
	return a
}

func TestShippedUnder(t *testing.T) {
	const noble = "Ubuntu:24.04:LTS"
	hwe := Package{Ecosystem: noble, Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"}
	tests := []struct {
		name     string
		pkg      Package
		affected []affectedPkg
		want     bool
	}{
		{
			// The record's linux-aws-7.0 entry lists the installed version:
			// it is that source's package, not the 6.8 linux-aws one.
			name: "another source of the same release lists the version",
			pkg:  hwe,
			affected: []affectedPkg{
				entry(noble, "linux-aws", "6.8.0-1070.76", "6.8.0-1073.79"),
				entry(noble, "linux-aws-7.0", "7.0.0-1018.19~24.04.1", "7.0.0-1021.22~24.04.1"),
			},
			want: false,
		},
		{
			name:     "above everything its own entry lists",
			pkg:      hwe,
			affected: []affectedPkg{entry(noble, "linux-aws", "6.8.0-1070.76", "6.8.0-1073.79")},
			want:     false,
		},
		{
			name:     "below everything its own entry lists",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "7.81.0-1"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.15", "8.5.0-2ubuntu10.16")},
			want:     false,
		},
		{
			name:     "listed version is kept",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "8.5.0-2ubuntu10.16"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.15", "8.5.0-2ubuntu10.16")},
			want:     true,
		},
		{
			// A version between two listed ones the list lacks: the list may
			// be stale, and staleness is no evidence.
			name:     "unlisted version inside the span is kept",
			pkg:      Package{Ecosystem: noble, Name: "snapd", Version: "2.78"},
			affected: []affectedPkg{entry(noble, "snapd", "2.76.3+ubuntu24.04", "2.78+ubuntu24.04")},
			want:     true,
		},
		{
			name:     "a span bound is inside",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "8.5.0-2ubuntu10.15"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.16", "8.5.0-2ubuntu10.15")},
			want:     true,
		},
		{
			name:     "debian binNMU matches its source version",
			pkg:      Package{Ecosystem: "Debian:12", Name: "bash", Version: "5.2.15-2+b2"},
			affected: []affectedPkg{entry("Debian:12", "bash", "5.2.15-2")},
			want:     true,
		},
		{
			// A later upload of the same upstream series than the list knows:
			// what a stale list looks like.
			name:     "newer upload than the list, same series, is kept",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "8.5.0-2ubuntu10.17"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.15", "8.5.0-2ubuntu10.16")},
			want:     true,
		},
		{
			name:     "binNMU of a newer upload, same series, is kept",
			pkg:      Package{Ecosystem: "Debian:12", Name: "bash", Version: "5.2.15-9+b1"},
			affected: []affectedPkg{entry("Debian:12", "bash", "5.2.15-2", "5.2.15-3")},
			want:     true,
		},
		{
			name:     "a newer upstream point release of the series is kept",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "8.5.1-1ubuntu1"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.16")},
			want:     true,
		},
		{
			name:     "above the list in another upstream series is dropped",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "8.6.0-1"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.15", "8.5.0-2ubuntu10.16")},
			want:     false,
		},
		{
			name:     "a higher epoch is another series",
			pkg:      Package{Ecosystem: noble, Name: "curl", Version: "1:8.5.0-2ubuntu10.17"},
			affected: []affectedPkg{entry(noble, "curl", "8.5.0-2ubuntu10.16")},
			want:     false,
		},
		{
			name:     "an entry enumerating no versions says nothing",
			pkg:      hwe,
			affected: []affectedPkg{entry(noble, "linux-aws")},
			want:     true,
		},
		{
			name:     "another release's entries are no evidence",
			pkg:      hwe,
			affected: []affectedPkg{entry("Ubuntu:22.04:LTS", "linux-aws", "5.15.0-1127.134"), entry("Ubuntu:26.04:LTS", "linux-aws-7.0", "7.0.0-1021.22~24.04.1")},
			want:     true,
		},
		{
			name:     "any own entry spanning the version is enough",
			pkg:      hwe,
			affected: []affectedPkg{entry(noble, "linux-aws", "6.8.0-1073.79"), entry(noble, "linux-aws", "7.0.0-1018.19~24.04.1", "7.0.0-1030.30~24.04.1")},
			want:     true,
		},
		{
			name:     "no affected entries at all is kept",
			pkg:      hwe,
			affected: nil,
			want:     true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := Vuln{ID: "UBUNTU-CVE-2026-0001", affected: tc.affected}
			got := ShippedUnder(tc.pkg, []Vuln{v})
			if tc.want {
				require.Len(t, got, 1)
			} else {
				require.Empty(t, got)
			}
		})
	}
}

func TestShippedUnder_FiltersEachAdvisory(t *testing.T) {
	p := Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-aws", Version: "7.0.0-1021.22~24.04.1"}
	stale := Vuln{ID: "A", affected: []affectedPkg{entry(p.Ecosystem, p.Name, "6.8.0-1073.79")}}
	shipped := Vuln{ID: "B", affected: []affectedPkg{entry(p.Ecosystem, p.Name, p.Version)}}
	got := ShippedUnder(p, []Vuln{stale, shipped})
	require.Len(t, got, 1)
	require.Equal(t, "B", got[0].ID)
	require.Nil(t, ShippedUnder(p, nil))
}

func TestUpstreamSeries(t *testing.T) {
	for v, want := range map[string]string{
		"7.0.0-1021.22~24.04.1":       ":7.0",
		"1:10.0p1-7+deb13u4":          "1:10.0",
		"8.5.0-2ubuntu10.17":          ":8.5",
		"2.78+ubuntu24.04":            ":2.78",
		"2.78":                        ":2.78",
		"5.2.15-2":                    ":5.2",
		"20240203":                    ":20240203",
		"2026b-0+deb12u1":             ":2026",
		"3.20251202.1ubuntu0.24.04.1": ":3.20251202",
	} {
		require.Equal(t, want, upstreamSeries(v), v)
	}
}
