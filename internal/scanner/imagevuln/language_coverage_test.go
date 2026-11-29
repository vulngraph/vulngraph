package imagevuln

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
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

func TestRegistryScan_UnreadPackageIdentityEmitsCoverageFinding(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		gap              bool
	}{
		{"invalid JSON", "app/node_modules/unknown/package.json", "{", true},
		{"unversioned private package", "app/node_modules/unknown/package.json", `{"name":"unknown","private":true}`, true},
		{"missing Python version", "usr/lib/python/site-packages/unknown.dist-info/METADATA", "Metadata-Version: 2.1\nName: unknown\n", true},
		{"readable package", "app/node_modules/known/package.json", `{"name":"known","version":"1.0.0"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref, digest := pushImage(t, layerFrom(t, map[string]string{
				"app/node_modules/lodash/package.json": `{"name":"lodash","version":"4.17.20"}`,
				tc.path:                                tc.body,
			}))
			vulns := &fakeVulns{byPkg: map[Package][]Vuln{
				{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}: {{CheckID: "CVE-2021-23337", Severity: finding.SeverityHigh}},
			}}
			res, err := New(testSource(), vulns).ScanImage(t.Context(), digest, ref)
			require.NoError(t, err)
			var foundGap, foundCVE bool
			for _, f := range res.Findings {
				foundGap = foundGap || f.ID == LanguageCoverageFindingID(digest)
				foundCVE = foundCVE || f.CheckID == "CVE-2021-23337"
			}
			require.Equal(t, tc.gap, foundGap, "unread identities must surface in the findings the worker persists: %s", res.LanguageGap)
			if tc.gap {
				require.Equal(t, 1, strings.Count(res.LanguageGap, tc.path), "the stream's gap must be reported once")
			}
			require.True(t, foundCVE, "a coverage gap must not hide observations from readable packages")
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
