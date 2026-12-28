package imagevuln

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The audit's image: the layer stream hit its byte budget before the base
// layer, so the dpkg database a newer layer rewrote was read and the
// os-release was not. Its packages carried the release-less "Debian" and were
// matched against every Debian release at once, raising thousands of CVEs
// fixed in the release it runs. They are now inventoried and linked but never
// asked, and the image's coverage finding says its OS packages are unmatched.
func TestScanImage_LostReleaseIsNotMatched(t *testing.T) {
	base := layerOf(t, 0,
		reg("usr/share/filler", 0o644, strings.Repeat("y", 8192)),
		reg("etc/os-release", 0o644, "ID=debian\nVERSION_ID=\"12\"\n"),
	)
	top := layerOf(t, 0,
		reg("var/lib/dpkg/status", 0o644, "Package: libbrotli1\nSource: brotli\nVersion: 1.0.9-2+deb12u1\n\n"),
		reg("app/node_modules/lodash/package.json", 0o644, `{"name":"lodash","version":"4.17.21"}`),
	)
	ref, digest := pushImage(t, base, top)

	vulns := &fakeVulns{}
	res, err := New(RegistryImageSource{MaxStreamBytes: 4096, Transport: loopbackTransport}, vulns).ScanImage(context.Background(), digest, ref)
	require.NoError(t, err)
	require.Equal(t, asset.CVEGapScanIncomplete, res.OSCVEGap)
	require.Equal(t, []Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, vulns.got,
		"only the language package is asked: the release-less OS package is matched against nothing")

	ids := map[string]string{}
	for _, a := range res.Assets {
		ids[a.ID] = a.Metadata["ecosystem"]
	}
	require.Equal(t, "Debian", ids["pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1"],
		"the package is still a node, under the id a release-less package keeps")
	require.Len(t, res.Edges, 2, "and still linked to the image")

	var coverage int
	for _, f := range res.Findings {
		require.NotEqual(t, "vulnerable_dependency", f.Type, "no CVE is raised on a release-less package")
		if f.CheckID == osCoverageCheckID {
			coverage++
			require.Equal(t, asset.CVEGapScanIncomplete, f.Metadata[asset.MetaPackageCVEGap])
		}
	}
	require.Equal(t, 1, coverage, "the image says its OS packages are not matched")
}

// A dpkg database with no os-release at all is the same unknown: not asked,
// and reported unknown_release.
func TestScanImage_NoOSReleaseIsNotMatched(t *testing.T) {
	fsys := fstest.MapFS{"var/lib/dpkg/status": {Data: []byte(dpkgFixture)}}
	vulns := &fakeVulns{}
	res, err := New(fixtureSource{fsys}, vulns).ScanImage(context.Background(), "sha256:norelease", "img:tag")
	require.NoError(t, err)
	require.Equal(t, asset.CVEGapUnknownRelease, res.OSCVEGap)
	require.Empty(t, vulns.got)
	require.Len(t, res.Edges, 2)
}
