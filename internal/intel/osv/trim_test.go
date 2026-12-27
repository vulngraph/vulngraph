package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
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

// bigAdvisory is a distro record shaped like the Ubuntu kernel ones that ran
// the worker out of memory: entries for many packages, each listing many
// versions. Entry i is package pkg<i> and lists versions "<i>.<j>".
func bigAdvisory(t *testing.T, id string, entries, versions int) string {
	t.Helper()
	type pkg struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	type aff struct {
		Package  pkg      `json:"package"`
		Versions []string `json:"versions"`
	}
	rec := struct {
		ID       string   `json:"id"`
		Upstream []string `json:"upstream"`
		Affected []aff    `json:"affected"`
	}{ID: id, Upstream: []string{"CVE-2026-" + strings.TrimPrefix(id, "UBUNTU-CVE-")}}
	for i := range entries {
		a := aff{Package: pkg{Ecosystem: "Ubuntu:22.04:LTS", Name: fmt.Sprintf("pkg%03d", i)}}
		for j := range versions {
			a.Versions = append(a.Versions, fmt.Sprintf("%d.%d", i, j))
		}
		rec.Affected = append(rec.Affected, a)
	}
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	return string(raw)
}

// A pass over many large advisories holds one part at a time: the advisories
// fetched while a part is built are at most its pair budget, the next part's
// fetches start only after the previous part was handed on (so it can be
// dropped), and each kept advisory carries only its askers' entries.
func TestQueryEach_BoundsEachPart(t *testing.T) {
	const (
		packages   = 40
		perPackage = 12
		advisories = 60
		budget     = 50
	)
	f := &fakeOSV{vulnsByPkg: map[string][]string{}, records: map[string]string{}}
	for a := range advisories {
		id := fmt.Sprintf("UBUNTU-CVE-%04d", a)
		f.records[id] = bigAdvisory(t, id, 200, 50)
	}
	var pkgs []Package
	for i := range packages {
		p := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: fmt.Sprintf("pkg%03d", i), Version: fmt.Sprintf("%d.7", i)}
		pkgs = append(pkgs, p)
		for k := range perPackage {
			f.vulnsByPkg[p.Ecosystem+"/"+p.Name+"@"+p.Version] = append(f.vulnsByPkg[p.Ecosystem+"/"+p.Name+"@"+p.Version],
				fmt.Sprintf("UBUNTU-CVE-%04d", (i+k)%advisories))
		}
	}
	srv := f.server(t)
	var decoded atomic.Int64 // advisories fetched and not yet handed on in a part
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			decoded.Add(1)
		}
		inner.ServeHTTP(w, r)
	})
	c := newTestClient(srv)
	c.partPairs = budget

	seen := map[Package]int{}
	parts := 0
	err := c.QueryEach(context.Background(), pkgs, func(part Part) error {
		parts++
		held := decoded.Swap(0)
		require.LessOrEqual(t, held, int64(budget), "a part holds at most its pair budget of advisories")
		require.LessOrEqual(t, len(part.Packages)*perPackage, budget)
		require.Empty(t, part.Incomplete)
		asked := map[string]bool{}
		for _, p := range part.Packages {
			seen[p]++
			asked[p.Name] = true
		}
		for p, vulns := range part.Affected {
			require.Len(t, vulns, perPackage, p)
			for _, v := range vulns {
				require.NotEmpty(t, v.affected)
				for _, a := range v.affected {
					require.True(t, asked[a.Package.Name], "%s keeps %s's entry, which no package of the part asked about", v.ID, a.Package.Name)
				}
				require.Equal(t, []string{"CVE-2026-" + strings.TrimPrefix(v.ID, "UBUNTU-CVE-")}, v.CheckIDs(p))
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, parts, 1, "the pass is split")
	require.Len(t, seen, packages)
	for p, n := range seen {
		require.Equal(t, 1, n, "%v is answered in exactly one part", p)
	}
}

// A part whose every fetch failed degrades like a single failure: its packages
// are incomplete, and the pass still answers the rest. Only a pass with no
// successful fetch at all fails (TestQuery_AllHydrateFailuresError).
func TestQueryEach_FailedPartIsIncompleteNotFatal(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-missing"}, "npm/b@1.0.0": {"GHSA-ok"}},
		records:    map[string]string{"GHSA-ok": `{"id":"GHSA-ok"}`},
	}
	c := newTestClient(f.server(t))
	c.partPairs = 1
	a, b := Package{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Package{Ecosystem: "npm", Name: "b", Version: "1.0.0"}
	got, incomplete, err := c.Query(context.Background(), []Package{a, b})
	require.NoError(t, err)
	require.True(t, incomplete[a], "a's advisory was not read")
	require.False(t, incomplete[b])
	require.Len(t, got[b], 1)
}

// A part's error stops the pass and is returned; later parts are not fetched.
func TestQueryEach_CallbackErrorStops(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"npm/a@1.0.0": {"GHSA-a"}, "npm/b@1.0.0": {"GHSA-b"}},
		records:    map[string]string{"GHSA-a": `{"id":"GHSA-a"}`, "GHSA-b": `{"id":"GHSA-b"}`},
	}
	c := newTestClient(f.server(t))
	c.partPairs = 1
	boom := fmt.Errorf("record failed")
	calls := 0
	err := c.QueryEach(context.Background(), []Package{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, {Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}, func(Part) error {
		calls++
		return boom
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 1, calls)
}
