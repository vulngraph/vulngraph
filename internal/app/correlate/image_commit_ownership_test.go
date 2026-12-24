package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const testImageSHA = "abc1234def5678abc1234def5678abc1234def56"

func imageCommitCheck(connector, imageID, verdict, repo, tag string) asset.Asset {
	meta := map[string]string{"connector": connector, "target_id": imageID, "verdict": verdict, "tag": tag, "searched_repos": "12"}
	if repo != "" {
		meta["repo"], meta["commit"] = repo, testImageSHA
	}
	return asset.Asset{ID: asset.ImageCommitID(connector, imageID), Type: asset.TypeDeclaredImageCommit, Metadata: meta}
}

// A tag found to be a commit of exactly one repository links that one image —
// not the other tags of the same path — says how it was linked, and grades a
// 7-character prefix low and a 10-character one medium.
func TestImageOwnership_CommitMatchLinksOnlyTheCheckedImage(t *testing.T) {
	for _, tc := range []struct {
		tag, confidence string
	}{
		{"abc1234", "low"},
		{"sha-abc1234", "low"},
		{"abc1234def", "medium"},
		{testImageSHA, "medium"},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			g := NewGraph([]asset.Asset{
				liveImage("image/sha256:aaa", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:"+tc.tag),
				liveImage("image/sha256:bbb", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:latest"),
				imageCommitCheck("conn-a", "image/sha256:aaa", asset.ImageCommitMatch, "example-corp/infra-tools", tc.tag),
				repoAsset("example-corp/infra-tools"),
			})
			edges := ImageOwnership{}.Correlate(g)
			require.Len(t, edges, 1)
			e := edges[0]
			require.Equal(t, "image/sha256:aaa", e.SrcID)
			require.Equal(t, "container_image", e.SrcType)
			require.Equal(t, "example-corp/infra-tools", e.DstID)
			require.Equal(t, "github_repo", e.DstType)
			require.Equal(t, EdgeDefinedIn, e.EdgeType)
			require.Equal(t, "tag_commit", e.Properties["provenance"])
			require.Equal(t, tc.confidence, e.Properties["confidence"])
			require.Equal(t, testImageSHA, e.Properties["commit"])
			require.Equal(t, tc.tag, e.Properties["tag"])
			require.Equal(t, "12", e.Properties["searched_repos"])
		})
	}
}

// Only a lone match links. A tag that looks like a SHA but matched nothing,
// matched several commits, or matched a commit newer than the image is a weak
// signal and stays unlinked; so does a match another connector contradicts or
// repeats, and a match whose image or repository is not in the view.
func TestImageOwnership_CommitCheckWithoutALoneMatchLinksNothing(t *testing.T) {
	img := liveImage("image/sha256:aaa", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:abc1234")
	repo := repoAsset("example-corp/infra-tools")
	match := func(connector string) asset.Asset {
		return imageCommitCheck(connector, img.ID, asset.ImageCommitMatch, repo.ID, "abc1234")
	}
	noCommit := match("conn-a")
	delete(noCommit.Metadata, "commit")
	for _, tc := range []struct {
		name  string
		input []asset.Asset
	}{
		{"no match", []asset.Asset{img, repo, imageCommitCheck("conn-a", img.ID, asset.ImageCommitNoMatch, "", "abc1234")}},
		{"ambiguous", []asset.Asset{img, repo, imageCommitCheck("conn-a", img.ID, asset.ImageCommitAmbiguous, "", "abc1234")}},
		{"commit after push", []asset.Asset{img, repo, imageCommitCheck("conn-a", img.ID, asset.ImageCommitAfterPush, repo.ID, "abc1234")}},
		{"match without a commit", []asset.Asset{img, repo, noCommit}},
		{"another connector finds it ambiguous", []asset.Asset{img, repo, match("conn-a"),
			imageCommitCheck("conn-b", img.ID, asset.ImageCommitAmbiguous, "", "abc1234")}},
		{"two connectors match", []asset.Asset{img, repo, repoAsset("other-corp/fork"), match("conn-a"),
			imageCommitCheck("conn-b", img.ID, asset.ImageCommitMatch, "other-corp/fork", "abc1234")}},
		{"image not live", []asset.Asset{repo, match("conn-a")}},
		{"repository not in view", []asset.Asset{img, match("conn-a")}},
		{"target is not an image", []asset.Asset{repo, {ID: "arn:aws:ecs:x", Type: "ecs_service"},
			imageCommitCheck("conn-a", "arn:aws:ecs:x", asset.ImageCommitMatch, repo.ID, "abc1234")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, ImageOwnership{}.Correlate(NewGraph(tc.input)))
		})
	}
}

// A match next to a connector that simply found nothing still links: a miss
// in another installation does not contradict it.
func TestImageOwnership_CommitMatchBesideAnotherConnectorsMiss(t *testing.T) {
	img := liveImage("image/sha256:aaa", "ghcr.io/example-corp/app:abc1234def")
	g := NewGraph([]asset.Asset{img, repoAsset("example-corp/app"),
		imageCommitCheck("conn-a", img.ID, asset.ImageCommitMatch, "example-corp/app", "abc1234def"),
		imageCommitCheck("conn-b", img.ID, asset.ImageCommitNoMatch, "", "abc1234def"),
	})
	edges := ImageOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	require.Equal(t, "example-corp/app", edges[0].DstID)
}
