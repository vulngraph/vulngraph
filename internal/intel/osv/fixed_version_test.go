package osv

import (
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
