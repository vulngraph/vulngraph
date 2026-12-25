package github

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Images a workflow builds and pushes to ECR carried "<semver>-<sha>" tags or
// plain version tags with the commit in their OCI annotations, and none was
// linked to its repository. The tag's trailing commit is searched; a plain
// version tag is checked by the revision its own manifest annotation names,
// and links only when GitHub finds that commit in exactly the repository the
// annotation names, before the push.
func TestCollectImageCommits_CIBuildTagsAndRevisions(t *testing.T) {
	noSearchSpacing(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	pushed := now.Add(-30 * 24 * time.Hour)
	before := pushed.Add(-48 * time.Hour)
	rev := sha("abc1234def56")
	other := sha("0dd0dd0dd0")
	var calls atomic.Int32
	srv := commitSearchServer(t, map[string]searchReply{
		"c0ffee1": {items: []searchItem{{"example-corp/collector", sha("c0ffee1"), before}}},
		rev:       {items: []searchItem{{"example-corp/collector", rev, before}}},
		other:     {items: []searchItem{{"example-corp/infra-tools", other, before}}},
	}, &calls)
	c := newTestCollector(srv)
	const path = "111111111111.dkr.ecr.us-east-1.amazonaws.com/collector"
	c.SetImageTagCandidates(commitCandidates(
		asset.ImageTagCandidate{ImageID: "image/sha256:semver", Path: path, Tag: "2.0.0-c0ffee1", PushedAt: pushed},
		asset.ImageTagCandidate{ImageID: "image/sha256:annotated", Path: path, Tag: "2.0.0", PushedAt: pushed,
			Revision: rev, SourceRepo: "example-corp/collector"},
		// The annotations name one repository and the commit is another's.
		asset.ImageTagCandidate{ImageID: "image/sha256:disagrees", Path: path, Tag: "0.20.0", PushedAt: pushed,
			Revision: other, SourceRepo: "example-corp/collector"},
		// A plain version tag with no revision names no commit.
		asset.ImageTagCandidate{ImageID: "image/sha256:plain", Path: path, Tag: "0.19.0", PushedAt: pushed},
	))

	rows := c.collectImageCommits(context.Background(), srv.URL, "tok", "conn-a",
		installRepos("example-corp/collector", "example-corp/infra-tools"), false, now)

	byImage := map[string]asset.Asset{}
	for _, r := range rows {
		byImage[r.Metadata["target_id"]] = r
	}
	require.Len(t, byImage, 3, "the plain version tag is not searched")
	require.EqualValues(t, 3, calls.Load())

	semver := byImage["image/sha256:semver"]
	require.Equal(t, asset.ImageCommitMatch, semver.Metadata[asset.MetaImageCommitVerdict])
	require.Equal(t, "example-corp/collector", semver.Metadata["repo"])
	require.Empty(t, semver.Metadata[asset.MetaImageCommitVia], "a tag check")

	annotated := byImage["image/sha256:annotated"]
	require.Equal(t, asset.ImageCommitMatch, annotated.Metadata[asset.MetaImageCommitVerdict])
	require.Equal(t, asset.ImageCommitViaRevision, annotated.Metadata[asset.MetaImageCommitVia])
	require.Equal(t, rev, annotated.Metadata[asset.MetaImageCommitSHA])
	require.Equal(t, "2.0.0", annotated.Metadata[asset.MetaImageCommitTag])

	disagrees := byImage["image/sha256:disagrees"]
	require.Equal(t, asset.ImageCommitAmbiguous, disagrees.Metadata[asset.MetaImageCommitVerdict])
	require.Empty(t, disagrees.Metadata["repo"], "annotations that disagree with GitHub link nothing")
}

func TestCommitToCheck(t *testing.T) {
	pushedAt := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		cand asset.ImageTagCandidate
		want string
	}{
		{asset.ImageTagCandidate{Tag: "2.0.0", Revision: sha("abc1234"), PushedAt: pushedAt}, sha("abc1234")},
		{asset.ImageTagCandidate{Tag: "2.0.0", Revision: "ABC1234DEF56", PushedAt: pushedAt}, "abc1234def56"},
		{asset.ImageTagCandidate{Tag: "abc1234", Revision: "not-a-sha", PushedAt: pushedAt}, "abc1234"},
		{asset.ImageTagCandidate{Tag: "2.0.0", Revision: "1234567", PushedAt: pushedAt}, ""},
		{asset.ImageTagCandidate{Tag: "2.0.0"}, ""},
		// No push time: the commit cannot be placed before the push.
		{asset.ImageTagCandidate{Tag: "2.0.0", Revision: sha("abc1234")}, ""},
	} {
		got, ok := commitToCheck(tc.cand)
		require.Equal(t, tc.want, got, tc.cand)
		require.Equal(t, tc.want != "", ok, tc.cand)
	}
}
