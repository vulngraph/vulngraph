package osv

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFixedVersionForInstalledInterval(t *testing.T) {
	const repeated = `[{"fixed":"5.0.0"},{"introduced":"3.0.0"},{"introduced":"0"},{"fixed":"2.0.0"}]`
	for _, tc := range []struct{ name, ecosystem, typ, version, events, want string }{
		{"first interval", "npm", "SEMVER", "1.0.0", repeated, "2.0.0"},
		{"reintroduced", "npm", "SEMVER", "3.1.0", repeated, "5.0.0"},
		{"former fix is older than installed", "npm", "SEMVER", "3.1.0", `[{"introduced":"0"},{"fixed":"2.0.0"},{"introduced":"3.0.0"},{"fixed":"5.0.0"}]`, "5.0.0"},
		{"gap", "npm", "SEMVER", "2.1.0", repeated, ""},
		{"fixed boundary", "npm", "SEMVER", "5.0.0", repeated, ""},
		{"open reintroduction", "npm", "SEMVER", "3.1.0", `[{"introduced":"0"},{"fixed":"2.0.0"},{"introduced":"3.0.0"}]`, ""},
		{"last affected is no fix", "Debian:12", "ECOSYSTEM", "1:1.0-1", `[{"introduced":"0"},{"last_affected":"1:2.0-1"}]`, ""},
		{"limit is no fix", "npm", "SEMVER", "1.0.0", `[{"introduced":"0"},{"limit":"2.0.0"}]`, ""},
		{"unknown ordering multi-interval", "Maven", "ECOSYSTEM", "4.1", repeated, ""},
		{"unknown ordering unique boundary", "Maven", "ECOSYSTEM", "1.0-beta", `[{"introduced":"0"},{"fixed":"2.0-rc"}]`, "2.0-rc"},
		{"commit is not a package fix", "npm", "GIT", "1.0.0", `[{"introduced":"0"},{"fixed":"abc123"}]`, ""},
		{"malformed semver", "npm", "SEMVER", "1.0.0", `[{"introduced":"0"},{"fixed":"broken"}]`, ""},
		{"absent installed version", "npm", "SEMVER", "", repeated, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"package":{"name":"lib","ecosystem":"` + tc.ecosystem + `"},"ranges":[{"type":"` + tc.typ + `","events":` + tc.events + `} ]}`
			var a affectedPkg
			require.NoError(t, json.Unmarshal([]byte(raw), &a))
			require.Equal(t, tc.want, (Vuln{affected: []affectedPkg{a}}).FixedVersion(Package{tc.ecosystem, "lib", tc.version}))
		})
	}
}

func TestFixedVersionAcrossStreams(t *testing.T) {
	entry := func(stream, events string, listed []string) affectedPkg {
		t.Helper()
		var a affectedPkg
		require.NoError(t, json.Unmarshal([]byte(`{"package":{"name":"lib","ecosystem":"Red Hat:enterprise_linux:9::`+stream+`"},"ranges":[{"type":"ECOSYSTEM","events":`+events+`}]}`), &a))
		a.Versions = listed
		return a
	}
	const fix3 = `[{"introduced":"0"},{"fixed":"1:3.0-1"}]`
	base := entry("baseos", fix3, nil)
	const next = `[{"introduced":"1:3.0-1"},{"fixed":"1:5.0-1"}]`
	p := Package{Ecosystem: "Red Hat:9", Name: "lib", Version: "1:2.9-1"}
	for _, tc := range []struct {
		name  string
		extra affectedPkg
		want  string
	}{
		{"same boundary", entry("appstream", fix3, nil), "1:3.0-1"},
		{"different boundaries", entry("appstream", `[{"introduced":"0"},{"fixed":"1:4.0-1"}]`, nil), ""},
		{"boundary still vulnerable on other stream", entry("appstream", next, nil), ""},
		{"explicitly affected boundary", entry("appstream", `[{"introduced":"1:6.0-1"}]`, []string{"1:3.0-1"}), ""},
		{"installed explicitly affected outside range", entry("appstream", `[{"introduced":"1:6.0-1"}]`, []string{"1:2.9-1"}), ""},
		{"unrelated later stream", entry("appstream", `[{"introduced":"1:6.0-1"}]`, nil), "1:3.0-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, entries := range [][]affectedPkg{{base, tc.extra}, {tc.extra, base}} {
				require.Equal(t, tc.want, (Vuln{affected: entries}).FixedVersion(p))
			}
		})
	}
}

// GHSA-9v8h-qqgm-4m35 and PYSEC-2026-4322 (recorded from api.osv.dev, trimmed
// to the brotli entry) both fix CVE-2026-111497 in 1.2.1. The image installed
// "Brotli": PyPI names compare case-insensitively, and the GHSA's
// introduced-1.0.3 range needs a PyPI version order to attribute its fix.
func TestFixedVersion_PyPIAcrossAdvisories(t *testing.T) {
	f := &fakeOSV{
		vulnsByPkg: map[string][]string{"PyPI/Brotli@1.2.0": {"GHSA-9v8h-qqgm-4m35", "PYSEC-2026-4322"}},
		records: map[string]string{
			"GHSA-9v8h-qqgm-4m35": fixture(t, "GHSA-9v8h-qqgm-4m35.json"),
			"PYSEC-2026-4322":     fixture(t, "PYSEC-2026-4322.json"),
		},
	}
	brotli := Package{Ecosystem: "PyPI", Name: "Brotli", Version: "1.2.0"}
	got, _, err := newTestClient(f.server(t)).Query(context.Background(), []Package{brotli})
	require.NoError(t, err)
	hits := Hits(brotli, got[brotli])
	require.Len(t, hits, 1)
	require.Equal(t, "CVE-2026-111497", hits[0].CheckID)
	require.Equal(t, "1.2.1", hits[0].FixedVersion(brotli))
}

func TestFixedVersion_PyPI(t *testing.T) {
	const ranged = `[{"introduced":"1.0.3"},{"fixed":"1.2.1"}]`
	for _, tc := range []struct{ name, installed, events, want string }{
		{"inside an ordered range", "1.2.0", ranged, "1.2.1"},
		{"below the range", "1.0.2", ranged, ""},
		{"zero padding is equal", "1.2.1.0", ranged, ""},
		{"multi-digit segments order numerically", "1.10.0", `[{"introduced":"1.9"},{"fixed":"1.10.1"}]`, "1.10.1"},
		{"pre-release fix keeps the unordered rule", "1.0", `[{"introduced":"0"},{"fixed":"2.0rc1"}]`, "2.0rc1"},
		{"pre-release in a reintroduced range is no fix", "1.0", `[{"introduced":"0.5"},{"fixed":"2.0rc1"}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a affectedPkg
			require.NoError(t, json.Unmarshal([]byte(`{"package":{"name":"my_lib","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":`+tc.events+`}]}`), &a))
			require.Equal(t, tc.want, (Vuln{affected: []affectedPkg{a}}).FixedVersion(Package{"PyPI", "My.Lib", tc.installed}))
		})
	}
}

func TestSamePackageName(t *testing.T) {
	require.True(t, samePackageName("PyPI", "brotli", "Brotli"))
	require.True(t, samePackageName("PyPI", "zope-interface", "Zope.Interface"))
	require.True(t, samePackageName("PyPI", "a-b", "a__b"))
	require.False(t, samePackageName("PyPI", "brotli", "brotlicffi"))
	require.False(t, samePackageName("npm", "Lodash", "lodash"), "only PyPI names are case-insensitive")
}
