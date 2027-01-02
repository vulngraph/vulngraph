package pkginventory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLockfileRealWorldVariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind ManifestKind
		data string
		want []InstalledPackage
	}{
		{"npm workspace", KindNpmLock, `{"packages":{"apps/web":{"version":"1.0.0"},"node_modules/example":{"version":"2.0.0"}}}`, []InstalledPackage{{Ecosystem: "npm", Name: "example", Version: "2.0.0", Source: "lock"}}},
		{"yarn nested version", KindYarnLock, "example@^1:\n  version \"1.2.3\"\n  dependencies:\n    version \"^1.0.0\"\n", []InstalledPackage{{Ecosystem: "npm", Name: "example", Version: "1.2.3", Source: "lock"}}},
		{"requirements", KindPyRequirements, "example[security]==2.31.0\nother==4.9.0; python_version < \"3.11\"\nthird==4.2.0 # via input\nfourth==2024.2.2 \\\n-r requirements.in\n--hash=sha256:abc\n-e local\n--index-url https://example.test\n", []InstalledPackage{
			{Ecosystem: "PyPI", Name: "example", Version: "2.31.0", Source: "lock"},
			{Ecosystem: "PyPI", Name: "other", Version: "4.9.0", Source: "lock"},
			{Ecosystem: "PyPI", Name: "third", Version: "4.2.0", Source: "lock"},
			{Ecosystem: "PyPI", Name: "fourth", Version: "2024.2.2", Source: "lock"},
		}},
		{"gem platform and prerelease", KindGemfileLock, "GEM\r\n  specs:\r\n    example (1.16.2-x86_64-linux)\r\n    other (1.2.3-rc1)\r\nDEPENDENCIES\r\n", []InstalledPackage{
			{Ecosystem: "RubyGems", Name: "example", Version: "1.16.2", Source: "lock"},
			{Ecosystem: "RubyGems", Name: "other", Version: "1.2.3-rc1", Source: "lock"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLockfile(tc.kind, "lock", []byte(tc.data))
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	for _, kind := range []ManifestKind{KindUvLock, KindPoetryLock, KindCargoLock} {
		eco := "PyPI"
		if kind == KindCargoLock {
			eco = "crates.io"
		}
		got, err := parseLockfile(kind, "lock", []byte("[[package]]\nname = 'example' # comment\nversion = '1.2.3' # comment\n"))
		require.NoError(t, err)
		require.Equal(t, []InstalledPackage{{Ecosystem: eco, Name: "example", Version: "1.2.3", Source: "lock"}}, got)
	}
}

func TestPnpmPeerSuffixIdentity(t *testing.T) {
	for _, tc := range []struct{ key, name string }{
		{"/@scope/example@1.2.3_@scope/peer@2.0.0", "@scope/example"},
		{"/example@1.2.3_peer@2.0.0", "example"},
		{"/@scope/example@1.2.3(peer@2.0.0)", "@scope/example"},
		{"/example@1.2.3(peer@2.0.0)", "example"},
	} {
		name, version := pnpmIdentity(tc.key)
		require.Equal(t, tc.name, name)
		require.Equal(t, "1.2.3", version)
	}
}

func TestNodeHeaderCacheIsNotRuntime(t *testing.T) {
	require.Equal(t, KindNodeVersionHeader, ClassifyManifest("usr/include/node/node_version.h", fileMode, 100))
	for _, p := range []string{"home/user/.cache/node/node_version.h", "home/user/node-gyp/1/include/node/node_version.h", "app/node_modules/a/node/node_version.h"} {
		require.Equal(t, KindNone, ClassifyManifest(p, fileMode, 100), p)
	}
}
