package pkginventory

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestNestedLockfiles(t *testing.T) {
	tests := []struct{ file, data, ecosystem, name, version string }{
		{"package-lock.json", `{"packages":{"node_modules/example":{"version":"1.2.3"}}}`, "npm", "example", "1.2.3"},
		{"requirements.txt", "example==1.2.3\n", "PyPI", "example", "1.2.3"},
		{"uv.lock", "[[package]]\nname = \"example\"\nversion = \"1.2.3\"\nsource = { editable = \".\" }\n", "PyPI", "example", "1.2.3"},
		{"poetry.lock", "[[package]]\nname = \"example\"\nversion = \"1.2.3\"\n", "PyPI", "example", "1.2.3"},
		{"Cargo.lock", "[[package]]\nname = \"example\"\nversion = \"1.2.3\"\n", "crates.io", "example", "1.2.3"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@scope/example@1.2.3(peer@2.0.0)':\n    resolution: {}\nsnapshots:\n  ignored@2.0.0:\n", "npm", "@scope/example", "1.2.3"},
		{"yarn.lock", "\"example@npm:^1.0\":\n  version: 1.2.3\n", "npm", "example", "1.2.3"},
		{"Gemfile.lock", "GEM\n  specs:\n    example (1.2.3)\n\nDEPENDENCIES\n", "RubyGems", "example", "1.2.3"},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			p := "app/" + tc.file
			kind := ClassifyManifest(p, fileMode, int64(len(tc.data)))
			require.True(t, kind.IsLanguage())
			want := InstalledPackage{Ecosystem: tc.ecosystem, Name: tc.name, Version: tc.version, Source: p}
			got, err := ParseManifest(kind, p, []byte(tc.data))
			require.NoError(t, err)
			require.Contains(t, got, want)
			inventory := InventoryPackages(context.Background(), fstest.MapFS{p: &fstest.MapFile{Data: []byte(tc.data)}})
			require.Contains(t, inventory.Packages, want)
			require.Equal(t, KindNone, ClassifyManifest("app/node_modules/a/"+tc.file, fileMode, 20))
			require.Equal(t, KindNone, ClassifyManifest("app/.git/"+tc.file, fileMode, 20))
		})
	}
}

func TestLockfileVariants(t *testing.T) {
	tests := []struct{ file, data, ecosystem, name, version string }{
		{"pnpm-lock.yaml", "packages:\n  /@scope/example@1.2.3(peer@2.0.0): {}\n", "npm", "@scope/example", "1.2.3"},
		{"pnpm-lock.yaml", "packages:\n  /example@1.2.3: {}\n", "npm", "example", "1.2.3"},
		{"yarn.lock", "\"@scope/example@^1.0\":\n  version \"1.2.3\"\n", "npm", "@scope/example", "1.2.3"},
		{"yarn.lock", "\"@scope/example@npm:^1.0\":\n  version: 1.2.3\n", "npm", "@scope/example", "1.2.3"},
		{"uv.lock", "[[package]]\nname = \"local\"\nsource = { virtual = \".\" }\n[[package]]\nname = \"example\"\nversion = \"1.2.3\"\n", "PyPI", "example", "1.2.3"},
	}
	for _, tc := range tests {
		t.Run(tc.file+tc.name+tc.data[:1], func(t *testing.T) {
			p := "app/" + tc.file
			got, err := ParseManifest(ClassifyManifest(p, fileMode, int64(len(tc.data))), p, []byte(tc.data))
			require.NoError(t, err)
			require.Equal(t, []InstalledPackage{{Ecosystem: tc.ecosystem, Name: tc.name, Version: tc.version, Source: p}}, got)
		})
	}
}

func TestLockfileEcosystemPURLs(t *testing.T) {
	for _, tc := range []struct{ ecosystem, name, want string }{
		{"npm", "@scope/example", "pkg:npm/@scope/example@1.2.3"},
		{"PyPI", "Example_Name", "pkg:pypi/example-name@1.2.3"},
		{"crates.io", "example", "pkg:cargo/example@1.2.3"},
		{"RubyGems", "Example", "pkg:gem/Example@1.2.3"},
	} {
		require.Equal(t, tc.want, PURL(InstalledPackage{Ecosystem: tc.ecosystem, Name: tc.name, Version: "1.2.3"}))
	}
}
