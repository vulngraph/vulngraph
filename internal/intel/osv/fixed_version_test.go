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

// An ecosystem with no local ordering (Alpine, Maven) names the fix of a range
// that is one interval wherever it starts: OSV matched the installed version,
// and one interval can have matched it only there. ALPINE-CVE-2026-34182 gives
// Alpine:v3.23 openssl [3.5.0, 3.5.7-r0) for libcrypto3 3.5.5-r0.
func TestFixedVersion_UnorderedEcosystems(t *testing.T) {
	for _, tc := range []struct {
		name, ecosystem, version, events string
		listed                           []string
		want                             string
	}{
		{"alpine, interval from 0", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"0"},{"fixed":"3.5.7-r0"}]`, nil, "3.5.7-r0"},
		{"alpine, interval from above 0", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"3.5.0"},{"fixed":"3.5.7-r0"}]`, nil, "3.5.7-r0"},
		{"alpine, fixed event first", "Alpine:v3.24", "3.5.7-r0", `[{"fixed":"3.5.8-r0"},{"introduced":"3.5.0"}]`, nil, "3.5.8-r0"},
		{"maven, interval from above 0", "Maven", "2.14.0", `[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]`, nil, "2.15.0"},
		{"alpine, two intervals", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"3.0.0"},{"fixed":"3.0.9-r0"},{"introduced":"3.5.0"},{"fixed":"3.5.7-r0"}]`, nil, ""},
		{"alpine, open interval", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"3.5.0"}]`, nil, ""},
		{"alpine, last affected is no fix", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"3.5.0"},{"last_affected":"3.5.6-r0"}]`, nil, ""},
		{"alpine, interval above 0 with listed versions", "Alpine:v3.23", "3.4.0-r0", `[{"introduced":"3.5.0"},{"fixed":"3.5.7-r0"}]`, []string{"3.4.0-r0"}, ""},
		{"alpine, fixed is the installed version", "Alpine:v3.23", "3.5.7-r0", `[{"introduced":"3.5.0"},{"fixed":"3.5.7-r0"}]`, nil, ""},
		{"alpine, empty bounds", "Alpine:v3.23", "3.5.5-r0", `[{"introduced":"3.5.0"},{"fixed":"3.5.0"}]`, nil, ""},
		{"pypi pre-release fix above 0 keeps the from-0 rule", "PyPI", "1.0", `[{"introduced":"0.5"},{"fixed":"2.0rc1"}]`, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a affectedPkg
			require.NoError(t, json.Unmarshal([]byte(`{"package":{"name":"openssl","ecosystem":"`+tc.ecosystem+`"},"ranges":[{"type":"ECOSYSTEM","events":`+tc.events+`}]}`), &a))
			a.Versions = tc.listed
			require.Equal(t, tc.want, (Vuln{affected: []affectedPkg{a}}).FixedVersion(Package{tc.ecosystem, "openssl", tc.version}))
		})
	}
}

// Two Alpine releases' entries in one record: only the installed release's
// entry names the fix.
func TestFixedVersion_AlpinePicksTheInstalledRelease(t *testing.T) {
	entry := func(release, fixed string) affectedPkg {
		var a affectedPkg
		require.NoError(t, json.Unmarshal([]byte(`{"package":{"name":"openssl","ecosystem":"Alpine:`+release+`"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.5.0"},{"fixed":"`+fixed+`"}]}]}`), &a))
		return a
	}
	v := Vuln{affected: []affectedPkg{entry("v3.23", "3.5.7-r0"), entry("v3.24", "3.5.8-r0")}}
	require.Equal(t, "3.5.7-r0", v.FixedVersion(Package{"Alpine:v3.23", "openssl", "3.5.5-r0"}))
	require.Equal(t, "3.5.8-r0", v.FixedVersion(Package{"Alpine:v3.24", "openssl", "3.5.7-r0"}))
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
