package correlate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// An OCI source alone links nothing, label or annotation: it is set by whoever
// built the image, and a label is inherited from the base image, so as a
// defined_in edge it would name the base image's repository the owner and
// hand it the derived image's exposure. It stays display-only lineage.
func TestImageOwnership_OCISourceAloneLinksNothing(t *testing.T) {
	for _, origin := range []string{asset.ImageSourceAnnotation, asset.ImageSourceLabel} {
		t.Run(origin, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				liveImage("image/sha256:aaa", "ghcr.io/example-corp/payments-api:1.4.0"),
				collect.ImageSourceAsset("image/sha256:aaa", "example-corp/payments-api", testImageSHA, origin, time.Now()),
				repoAsset("example-corp/payments-api"),
			})
			require.Empty(t, ImageOwnership{}.Correlate(g))
		})
	}
}

// An image a workflow built with a plain version tag is linked by the commit
// its own revision annotation names, once GitHub found that commit in the
// annotated repository: provenance oci_revision, medium, never high.
func TestImageOwnership_VerifiedRevisionLinks(t *testing.T) {
	const img, repo = "image/sha256:aaa", "example-corp/payments-api"
	check := imageCommitCheck("conn-a", img, asset.ImageCommitMatch, repo, "1.4.0")
	check.Metadata[asset.MetaImageCommitVia] = asset.ImageCommitViaRevision
	g := NewGraph([]asset.Asset{
		liveImage(img, "ghcr.io/example-corp/payments-api:1.4.0"),
		check,
		collect.ImageSourceAsset(img, repo, testImageSHA, asset.ImageSourceAnnotation, time.Now()),
		repoAsset(repo),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, repo, edges[0].DstID)
	require.Equal(t, asset.ImageCommitViaRevision, edges[0].Properties["provenance"])
	require.Equal(t, "medium", edges[0].Properties["confidence"])
	require.Equal(t, "agrees", edges[0].Properties["oci_source"])
}

// A lone tag commit match is corroborated only by the image's own annotation
// naming the same repository with an agreeing revision: then a short tag
// prefix grades medium. A label, another repository or a disagreeing or short
// revision leaves the commit link as the tag alone grades it.
func TestImageOwnership_AnnotationCorroboratesACommitMatch(t *testing.T) {
	const img, repo, tag = "image/sha256:aaa", "example-corp/payments-api", "abc1234"
	for _, tc := range []struct {
		name, srcRepo, rev, origin string
		confidence, agrees         string
	}{
		{"annotation agrees", repo, testImageSHA, asset.ImageSourceAnnotation, "medium", "agrees"},
		{"annotation with a long prefix agrees", repo, testImageSHA[:12], asset.ImageSourceAnnotation, "medium", "agrees"},
		{"a label never corroborates", repo, testImageSHA, asset.ImageSourceLabel, "low", ""},
		{"another repository", "example-corp/base-images", testImageSHA, asset.ImageSourceAnnotation, "low", ""},
		{"a disagreeing revision", repo, "ffffffffffffffffffffffffffffffffffffffff", asset.ImageSourceAnnotation, "low", ""},
		{"a revision too short to prove the commit", repo, testImageSHA[:7], asset.ImageSourceAnnotation, "low", ""},
		{"no revision", repo, "", asset.ImageSourceAnnotation, "low", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				liveImage(img, "ghcr.io/example-corp/payments-api:"+tag),
				imageCommitCheck("conn-a", img, asset.ImageCommitMatch, repo, tag),
				collect.ImageSourceAsset(img, tc.srcRepo, tc.rev, tc.origin, time.Now()),
				repoAsset(repo),
				repoAsset("example-corp/base-images"),
			})
			edges := ImageOwnership{}.Correlate(g)
			require.Len(t, edges, 1, "one link, the commit match's")
			e := edges[0]
			require.Equal(t, repo, e.DstID)
			require.Equal(t, "tag_commit", e.Properties["provenance"])
			require.Equal(t, tc.confidence, e.Properties["confidence"])
			require.Equal(t, tc.agrees, e.Properties["oci_source"])
		})
	}
}
