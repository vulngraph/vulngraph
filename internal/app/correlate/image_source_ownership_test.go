package correlate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// An image whose OCI source names a repository in the graph links to it with
// the commit it names: medium from a manifest annotation, low from a config
// label alone, which may be the base image's.
func TestImageOwnership_OCISourceLinksTheImage(t *testing.T) {
	for _, tc := range []struct {
		origin, confidence string
	}{
		{asset.ImageSourceAnnotation, "medium"},
		{asset.ImageSourceLabel, "low"},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				liveImage("image/sha256:aaa", "ghcr.io/example-corp/payments-api:1.4.0"),
				collect.ImageSourceAsset("image/sha256:aaa", "example-corp/payments-api", testImageSHA, tc.origin, time.Now()),
				repoAsset("example-corp/payments-api"),
			})
			edges := ImageOwnership{}.Correlate(g)
			require.Len(t, edges, 1)
			e := edges[0]
			require.Equal(t, "image/sha256:aaa", e.SrcID)
			require.Equal(t, "example-corp/payments-api", e.DstID)
			require.Equal(t, EdgeDefinedIn, e.EdgeType)
			require.Equal(t, "oci_label", e.Properties["provenance"])
			require.Equal(t, tc.confidence, e.Properties["confidence"])
			require.Equal(t, testImageSHA, e.Properties["commit"])
			require.Equal(t, tc.origin, e.Properties["source_origin"])
		})
	}
}

// A source naming a repository the graph does not hold, or an image not in
// the view, links nothing: the image's repository stays unknown.
func TestImageOwnership_OCISourceWithoutBothEndsLinksNothing(t *testing.T) {
	src := collect.ImageSourceAsset("image/sha256:aaa", "example-corp/payments-api", "", asset.ImageSourceAnnotation, time.Now())
	for _, tc := range []struct {
		name  string
		input []asset.Asset
	}{
		{"repository not in the graph", []asset.Asset{liveImage("image/sha256:aaa", "ghcr.io/example-corp/payments-api:1"), src}},
		{"image not in the view", []asset.Asset{repoAsset("example-corp/payments-api"), src}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, ImageOwnership{}.Correlate(NewGraph(tc.input)))
		})
	}
}
