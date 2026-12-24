package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// An image no repository is linked to says which lineage paths were tried and
// what was not read, never a bare "unknown"; a linked image carries no reason.
func TestLocations_OwnerReasonStatesTheEvidence(t *testing.T) {
	f := locationsFixture()
	f.imageCoverage = RepoImageCoverage{Read: 40, Partial: 2, Unread: 9}
	other := f.assets["image/sha256:bbb"]
	other.Name += ":c0ffee1"
	f.assets[other.ID] = other
	f.assets[ImageCommitID(other.ID)] = Asset{ID: ImageCommitID(other.ID), Type: TypeDeclaredImageCommit,
		Metadata: map[string]string{"target_id": other.ID, MetaImageCommitVerdict: ImageCommitNoMatch, MetaImageCommitRepos: "51"}}

	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Empty(t, imageByID(t, l, "image/sha256:aaa").OwnerReason, "a linked image needs no reason")
	require.Equal(t,
		"no workflow, compose file or other file naming this image path was found in the 40 repositories read (2 read in part, 9 not read); "+
			`tag "c0ffee1" matches no commit on the default branch of the 51 repositories the GitHub App can read; `+
			"OCI source labels are not collected",
		imageByID(t, l, "image/sha256:bbb").OwnerReason)
}

// Evidence that cannot be read is said to be unread, and the locations read
// still answers.
func TestLocations_OwnerReasonUnreadEvidence(t *testing.T) {
	f := locationsFixture()
	f.imageCoverageErr = errors.New("clickhouse down")
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Equal(t, ownerReasonUnread, imageByID(t, l, "image/sha256:bbb").OwnerReason)
}

func TestTagReason(t *testing.T) {
	check := func(verdict string, meta ...string) Asset {
		m := map[string]string{MetaImageCommitVerdict: verdict, MetaImageCommitRepos: "12"}
		for i := 0; i+1 < len(meta); i += 2 {
			m[meta[i]] = meta[i+1]
		}
		return Asset{Type: TypeDeclaredImageCommit, Metadata: m}
	}
	for _, tc := range []struct {
		name    string
		tag     string
		check   Asset
		checked bool
		want    string
	}{
		{"untagged", "", Asset{}, false, "the image has no tag to match to a commit"},
		{"not commit-shaped", "v1.2.3", Asset{}, false, `tag "v1.2.3" is not a commit SHA`},
		{"all digits", "1234567", Asset{}, false, `tag "1234567" is not a commit SHA`},
		{"unchecked", "abc1234", Asset{}, false, `tag "abc1234" looks like a commit SHA but has not been checked against commits yet`},
		{"no match", "abc1234", check(ImageCommitNoMatch), true,
			`tag "abc1234" matches no commit on the default branch of the 12 repositories the GitHub App can read`},
		{"ambiguous", "abc1234", check(ImageCommitAmbiguous), true,
			`tag "abc1234" matches commits in more than one repository, so it names none`},
		{"after push", "abc1234", check(ImageCommitAfterPush, "repo", "example-corp/app"), true,
			`tag "abc1234" matches a commit of example-corp/app made after the image was pushed, so it is not the image's source`},
		{"match pending correlation", "abc1234", check(ImageCommitMatch, "repo", "example-corp/app", MetaImageCommitSHA, "abc1234ff"), true,
			`tag "abc1234" is commit abc1234ff of example-corp/app; the link appears after the next correlation`},
		{"unknown verdict", "abc1234", check("garbled"), true,
			`tag "abc1234" was checked against commits, but the result is unreadable`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tagReason(tc.tag, tc.check, tc.checked))
		})
	}
}

func TestPathReason(t *testing.T) {
	require.Equal(t, "no repository's files have been read for the image paths they name", pathReason(RepoImageCoverage{}))
	require.Equal(t, "no workflow, compose file or other file naming this image path was found in the 5 repositories read",
		pathReason(RepoImageCoverage{Read: 5}))
	require.Equal(t, "no workflow, compose file or other file naming this image path was found in the 0 repositories read (3 not read)",
		pathReason(RepoImageCoverage{Unread: 3}))
}

func TestRepoImageCoverageBuckets(t *testing.T) {
	var c RepoImageCoverage
	for cov, n := range map[string]uint64{"complete": 4, "partial": 2, "unknown": 7, "": 1, "not_collected_archived": 9} {
		c.add(cov, n)
	}
	require.Equal(t, RepoImageCoverage{Read: 4, Partial: 2, Unread: 8}, c)
}

func TestImageTag(t *testing.T) {
	path, tag := ImageTag("123456789012.dkr.ecr.us-west-1.amazonaws.com/Team-App:c0ffee1")
	require.Equal(t, "123456789012.dkr.ecr.us-west-1.amazonaws.com/team-app", path)
	require.Equal(t, "c0ffee1", tag)
	path, tag = ImageTag("localhost:5000/app")
	require.Equal(t, "localhost:5000/app", path)
	require.Empty(t, tag)
}
