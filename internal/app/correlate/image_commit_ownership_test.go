package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func imageCommitCheck(imageID, verdict, repo, sha string) asset.Asset {
	meta := map[string]string{"target_id": imageID, "verdict": verdict, "tag": "abc1234"}
	if repo != "" {
		meta["repo"], meta["commit"] = repo, sha
	}
	return asset.Asset{ID: asset.ImageCommitID(imageID), Type: asset.TypeDeclaredImageCommit, Metadata: meta}
}

// A tag found to be a commit of exactly one readable repository links that one
// image — not the other tags of the same path — and says how it was linked.
func TestImageOwnership_CommitMatchLinksOnlyTheCheckedImage(t *testing.T) {
	const sha = "abc1234def5678abc1234def5678abc1234def56"
	g := NewGraph([]asset.Asset{
		liveImage("image/sha256:aaa", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:abc1234"),
		liveImage("image/sha256:bbb", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:latest"),
		imageCommitCheck("image/sha256:aaa", asset.ImageCommitMatch, "example-corp/infra-tools", sha),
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
	require.Equal(t, "medium", e.Properties["confidence"])
	require.Equal(t, sha, e.Properties["commit"])
}

// Only a match links. A tag that looks like a SHA but matched nothing, matched
// several repositories, or matched a commit newer than the image is a weak
// signal and stays unlinked; so does a match whose image or repository is not
// in the view.
func TestImageOwnership_CommitCheckWithoutAMatchLinksNothing(t *testing.T) {
	img := liveImage("image/sha256:aaa", "123456789012.dkr.ecr.us-east-1.amazonaws.com/team-app:abc1234")
	repo := repoAsset("example-corp/infra-tools")
	for _, tc := range []struct {
		name  string
		input []asset.Asset
	}{
		{"no match", []asset.Asset{img, repo, imageCommitCheck(img.ID, asset.ImageCommitNoMatch, "", "")}},
		{"ambiguous", []asset.Asset{img, repo, imageCommitCheck(img.ID, asset.ImageCommitAmbiguous, "", "")}},
		{"commit after push", []asset.Asset{img, repo, imageCommitCheck(img.ID, asset.ImageCommitAfterPush, repo.ID, "abc1234ff")}},
		{"match without a commit", []asset.Asset{img, repo, imageCommitCheck(img.ID, asset.ImageCommitMatch, repo.ID, "")}},
		{"image not live", []asset.Asset{repo, imageCommitCheck(img.ID, asset.ImageCommitMatch, repo.ID, "abc1234ff")}},
		{"repository not in view", []asset.Asset{img, imageCommitCheck(img.ID, asset.ImageCommitMatch, repo.ID, "abc1234ff")}},
		{"target is not an image", []asset.Asset{repo, {ID: "arn:aws:ecs:x", Type: "ecs_service"},
			imageCommitCheck("arn:aws:ecs:x", asset.ImageCommitMatch, repo.ID, "abc1234ff")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Empty(t, ImageOwnership{}.Correlate(NewGraph(tc.input)))
		})
	}
}
