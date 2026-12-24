package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func commitCheckRow(connector, imageID, verdict string, meta ...string) Asset {
	m := map[string]string{MetaImageCommitConnector: connector, "target_id": imageID, MetaImageCommitVerdict: verdict, MetaImageCommitRepos: "51"}
	for i := 0; i+1 < len(meta); i += 2 {
		m[meta[i]] = meta[i+1]
	}
	return Asset{ID: ImageCommitID(connector, imageID), Type: TypeDeclaredImageCommit, Metadata: m}
}

// An image no repository is linked to says, per GitHub connector, which
// lineage paths were tried and what was not read, never a bare "unknown"; a
// linked image carries no reason.
func TestLocations_OwnerReasonStatesTheEvidencePerConnector(t *testing.T) {
	f := locationsFixture()
	f.imageCoverage = map[string]RepoImageCoverage{
		"11111111-aaaa": {Read: 40, Partial: 2, Unread: 9},
		"22222222-bbbb": {Read: 3},
	}
	other := f.assets["image/sha256:bbb"]
	other.Name += ":c0ffee1"
	f.assets[other.ID] = other
	row := commitCheckRow("11111111-aaaa", other.ID, ImageCommitNoMatch)
	f.assets[row.ID] = row

	names := func(context.Context) (map[string]string, error) {
		return map[string]string{"22222222-bbbb": "example org app"}, nil
	}
	l, err := NewService(f).WithConnectorNames(names).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Empty(t, imageByID(t, l, "image/sha256:aaa").OwnerReason, "a linked image needs no reason")
	require.Equal(t,
		"GitHub connector 11111111: no workflow, compose file or other file naming this image path was found in the 40 repositories it read "+
			`(2 read in part, 9 not read), and tag "c0ffee1" matches no commit on the default branch of the 51 repositories its installation can read; `+
			`GitHub connector "example org app": no workflow, compose file or other file naming this image path was found in the 3 repositories it read, `+
			`and tag "c0ffee1" looks like a commit SHA but has not been checked against its commits yet; `+
			"its OCI source label has not been read: the image has not been scanned",
		imageByID(t, l, "image/sha256:bbb").OwnerReason)
}

// Unreadable connector names fall back to ids; the reason still answers.
func TestLocations_OwnerReasonConnectorNamesUnread(t *testing.T) {
	f := locationsFixture()
	f.imageCoverage = map[string]RepoImageCoverage{"22222222-bbbb": {Read: 3}}
	l, err := NewService(f).WithConnectorNames(func(context.Context) (map[string]string, error) {
		return nil, errors.New("postgres down")
	}).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Contains(t, imageByID(t, l, "image/sha256:bbb").OwnerReason, "GitHub connector 22222222: ")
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

func TestOwnerReason(t *testing.T) {
	cov := map[string]RepoImageCoverage{"conn-a": {Read: 5}}
	live := map[string]bool{"example-corp/a": true, "example-corp/b": true}
	require.Equal(t, `no GitHub connector has read any repository; tag "abc1234" looks like a commit SHA but has not been checked against its commits yet`,
		ownerReason("abc1234", nil, lineageEvidence{}))
	matchA := commitCheckRow("conn-a", "img", ImageCommitMatch, "repo", "example-corp/a", MetaImageCommitSHA, "abc1234ff")

	two := []Asset{matchA, commitCheckRow("conn-b", "img", ImageCommitMatch, "repo", "example-corp/b", MetaImageCommitSHA, "abc1234ee")}
	got := ownerReason("abc1234", two, lineageEvidence{coverage: cov, liveRepo: live})
	require.Contains(t, got, "GitHub connector conn-b: none of its repositories' files have been read")
	require.Contains(t, got, `tag "abc1234" is commit abc1234ff of example-corp/a, but another GitHub connector also matched the tag, so nothing is linked`)
	require.NotContains(t, got, "the link appears after the next correlation")

	// A match beside another connector's ambiguous verdict links nothing either.
	contradicted := []Asset{matchA, commitCheckRow("conn-b", "img", ImageCommitAmbiguous)}
	got = ownerReason("abc1234", contradicted, lineageEvidence{coverage: cov, liveRepo: live})
	require.Contains(t, got, `tag "abc1234" is commit abc1234ff of example-corp/a, but another GitHub connector found the tag ambiguous, so nothing is linked`)
	require.NotContains(t, got, "the link appears after the next correlation")

	// A match beside another connector's miss is pending, not contradicted.
	pending := []Asset{matchA, commitCheckRow("conn-b", "img", ImageCommitNoMatch)}
	require.Contains(t, ownerReason("abc1234", pending, lineageEvidence{coverage: cov, liveRepo: live}),
		"the link appears after the next correlation")
}

func TestTagReason(t *testing.T) {
	check := func(verdict string, meta ...string) Asset { return commitCheckRow("c", "img", verdict, meta...) }
	live := map[string]bool{"example-corp/app": true}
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
		{"unchecked", "abc1234", Asset{}, false, `tag "abc1234" looks like a commit SHA but has not been checked against its commits yet`},
		{"no match", "abc1234", check(ImageCommitNoMatch), true,
			`tag "abc1234" matches no commit on the default branch of the 51 repositories its installation can read`},
		{"ambiguous", "abc1234", check(ImageCommitAmbiguous), true,
			`tag "abc1234" names more than one commit, or a commit outside its 51 repositories, so it names none`},
		{"after push", "abc1234", check(ImageCommitAfterPush, "repo", "example-corp/app"), true,
			`tag "abc1234" matches a commit of example-corp/app made after the image was pushed, so it is not the image's source`},
		{"match pending correlation", "sha-abc1234", check(ImageCommitMatch, "repo", "example-corp/app", MetaImageCommitSHA, "abc1234ff"), true,
			`tag "sha-abc1234" is commit abc1234ff of example-corp/app, the only one of its 51 repositories; the link appears after the next correlation`},
		{"match on a repository that is gone", "abc1234", check(ImageCommitMatch, "repo", "example-corp/gone", MetaImageCommitSHA, "abc1234ff"), true,
			`tag "abc1234" is commit abc1234ff of example-corp/gone, which is no longer in the GitHub inventory, so nothing is linked`},
		{"unknown verdict", "abc1234", check("garbled"), true,
			`tag "abc1234" was checked against commits, but the result is unreadable`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tagReason(tc.tag, tc.check, tc.checked, live, ""))
		})
	}
}

func TestPathReason(t *testing.T) {
	require.Equal(t, "none of its repositories' files have been read for the image paths they name", pathReason(RepoImageCoverage{}))
	require.Equal(t, "no workflow, compose file or other file naming this image path was found in the 5 repositories it read",
		pathReason(RepoImageCoverage{Read: 5}))
	require.Equal(t, "no workflow, compose file or other file naming this image path was found in the 0 repositories it read (3 not read)",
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

// The OCI source clause says what the image's own label named, that it is
// unverified and links nothing, or why it was never read: an unscanned
// image's labels are unknown, not empty.
func TestSourceReason(t *testing.T) {
	src := Asset{ID: ImageSourceID("img"), Type: TypeDeclaredImageSource, Metadata: map[string]string{"target_id": "img", "repo": "example-corp/api", MetaImageSourceOrigin: ImageSourceLabel}}
	ann := Asset{ID: ImageSourceID("img"), Type: TypeDeclaredImageSource, Metadata: map[string]string{
		"target_id": "img", "repo": "example-corp/api", MetaImageSourceOrigin: ImageSourceAnnotation, MetaImageSourceCommit: "0123456789abcdef0123"}}
	for _, tc := range []struct {
		name string
		ev   lineageEvidence
		want string
	}{
		{"never scanned", lineageEvidence{}, "its OCI source label has not been read: the image has not been scanned"},
		{"scanned, no label", lineageEvidence{scanned: map[string]bool{"img": true}},
			"its OCI source label (org.opencontainers.image.source) names no GitHub repository"},
		{"names a repository not in inventory", lineageEvidence{scanned: map[string]bool{"img": true}, sources: map[string]Asset{"img": src}},
			"its OCI source label names example-corp/api (unverified), which is not in the GitHub inventory"},
		{"a label naming a listed repository is unverified", lineageEvidence{sources: map[string]Asset{"img": src}, liveRepo: map[string]bool{"example-corp/api": true}},
			"its OCI source label names example-corp/api, unverified: whoever built the image sets it, and a label can be the base image's, so it links nothing until a commit check of the image's tag confirms that repository"},
		{"so is an annotation, with its revision", lineageEvidence{sources: map[string]Asset{"img": ann}, liveRepo: map[string]bool{"example-corp/api": true}},
			"its OCI source annotation names example-corp/api at commit 0123456789ab, unverified: whoever built the image sets it, and a label can be the base image's, so it links nothing until a commit check of the image's tag confirms that repository"},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, sourceReason("img", tc.ev)) })
	}
}

// A scanned image's label is read through the locations path: its reason
// names what the label said.
func TestLocations_OwnerReasonNamesTheOCISource(t *testing.T) {
	f := locationsFixture()
	f.scannedImages = map[string]bool{"image/sha256:bbb": true}
	l, err := NewService(f).Locations(context.Background(), testPkgID, LocationsFilter{})
	require.NoError(t, err)
	require.Contains(t, imageByID(t, l, "image/sha256:bbb").OwnerReason,
		"its OCI source label (org.opencontainers.image.source) names no GitHub repository")
}
