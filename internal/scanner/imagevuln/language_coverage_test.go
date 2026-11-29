package imagevuln

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestNestedManifestFailuresReachScanCoverage(t *testing.T) {
	for _, tc := range []struct {
		path, body string
		valid      bool
	}{
		{"app/node_modules/broken/package.json", "{", false},
		{"app/node_modules/broken/package.json", `{"name":"broken"}`, false},
		{"usr/lib/python/site-packages/broken.dist-info/METADATA", "Name: broken\n", false},
		{"usr/lib/python/site-packages/broken.dist-info/METADATA", "Version: 1.0\n", false},
		{"app/node_modules/valid/package.json", `{"name":"valid","version":"1.0"}`, true},
		{"usr/lib/python/site-packages/valid.dist-info/METADATA", "Name: valid\nVersion: 1.0\n", true},
	} {
		t.Run(tc.path+tc.body, func(t *testing.T) {
			root := fstest.MapFS{tc.path: {Data: []byte(tc.body)}}
			result, err := New(fixtureSource{root}, &fakeVulns{}).ScanImage(t.Context(), "sha256:fixture", "fixture")
			require.NoError(t, err)
			require.Equal(t, tc.valid, result.LanguageGap == "", "a malformed installed manifest is not a package-free image")
			walk, err := (RegistryImageSource{}).readManifests(imageOf(t, layerOf(t, 0, reg(tc.path, 0o644, tc.body))))
			require.NoError(t, err)
			require.Equal(t, tc.valid, walk.languageGap == "", "streamed manifests must report the same gap")
		})
	}
}

func TestNestedManifestReadErrorReachesScanCoverage(t *testing.T) {
	name := "app/node_modules/observed/package.json"
	root := auditReadFailureFS{FS: fstest.MapFS{name: {Data: []byte(`{"name":"observed","version":"1.0"}`)}}, path: name}
	result, err := New(fixtureSource{root}, &fakeVulns{}).ScanImage(t.Context(), "sha256:fixture", "fixture")
	require.NoError(t, err)
	require.NotEmpty(t, result.LanguageGap)
}
