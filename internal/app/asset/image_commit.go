package asset

import (
	"regexp"
	"strings"
	"time"
)

// TypeDeclaredImageCommit is the row recording whether a container image's tag
// was checked against the commits of the repositories one GitHub connector's
// installation can read. One row per connector and image (ImageCommitID),
// written by the GitHub collector; the image_ownership correlate rule turns a
// lone match into
// (container_image)-[:defined_in {provenance: tag_commit}]->(github_repo).
// A commit never changes, so a row is not retired by a sweep: it ages out with
// the table's TTL and the collector checks the image again.
const TypeDeclaredImageCommit = "declared_image_commit"

// Metadata keys of a declared_image_commit row. "target_id" (the image id),
// "repo" and "image" (the tag-free path) are the shared keys the other
// declared_* rows use.
const (
	// MetaImageCommitConnector is the GitHub connector whose installation
	// was searched.
	MetaImageCommitConnector = "connector"
	MetaImageCommitVerdict   = "verdict"
	MetaImageCommitTag       = "tag"
	MetaImageCommitSHA       = "commit"
	MetaImageCommitDate      = "committed_at"
	// MetaImageCommitRepos is how many repositories the search covered: the
	// installation's repositories, read or not — commit search does not depend
	// on a repository's source having been read.
	MetaImageCommitRepos = "searched_repos"
	// MetaImageCommitVia is what named the commit: ImageCommitViaRevision for
	// the image's OCI revision annotation, absent for its tag.
	MetaImageCommitVia = "via"
)

// ImageCommitViaRevision marks a commit check of an image's OCI revision
// annotation (org.opencontainers.image.revision on its own manifest), the
// commit a CI build that pushes the image records.
const ImageCommitViaRevision = "oci_revision"

// Verdicts of a commit check. Only ImageCommitMatch links the image.
const (
	// ImageCommitMatch: the tag prefixes exactly one commit, in exactly one
	// repository, that repository is the installation's, and the commit is
	// no newer than the image.
	ImageCommitMatch = "match"
	// ImageCommitNoMatch: no repository the installation can search has a
	// commit with this prefix on its default branch (the branch commit search
	// indexes).
	ImageCommitNoMatch = "no_match"
	// ImageCommitAmbiguous: the prefix names more than one commit or
	// repository, or a repository outside the installation's listing.
	ImageCommitAmbiguous = "ambiguous"
	// ImageCommitAfterPush: the only matching commit is newer than the
	// image, so it cannot be what the image was built from.
	ImageCommitAfterPush = "after_push"
)

// ImageCommitID is the declared_image_commit row id of an image checked by one
// GitHub connector.
func ImageCommitID(connectorID, imageID string) string {
	return TypeDeclaredImageCommit + ":" + connectorID + ":" + imageID
}

// commitShapedRE is an abbreviated or full git SHA-1 ending a tag: bare, in
// docker/metadata-action's "sha-<short>" form, after a version
// ("2.0.0-c0ffee1", git describe's "v1.2.3-4-gabc1234") or after a branch
// or channel name ("main-abc1234"), the shapes a CI build that pushes to a
// registry stamps. Its ClickHouse spelling is commitTagRE.
var commitShapedRE = regexp.MustCompile(`^(?:(?:v?[0-9]+(?:[.][0-9]+)+(?:[-+.][0-9A-Za-z]+)*|[A-Za-z][0-9A-Za-z._-]*)[-_+.])?(?:sha-|g)?([0-9a-f]{7,40})$`)

// leadingCommitRE is a full git SHA-1 leading a tag, followed by the image or
// variant a monorepo build names ("<sha>-web"). Only a full SHA counts there:
// a short hex run leading a tag is as often a word ("cafe-") as a commit. Its
// ClickHouse spelling is leadingCommitTagRE.
var leadingCommitRE = regexp.MustCompile(`^([0-9a-f]{40})[-_.][0-9A-Za-z._-]+$`)

// CommitPrefix returns the commit prefix an image tag could be: the tag itself,
// the full SHA that leads it before a suffix, or the hex that ends it after
// "sha-", a version or a branch name. An all-digit
// prefix is refused: build numbers and dates (20240611) are hex too, and would
// prefix-match some commit somewhere by chance; so is a "sha256-" tag, which
// names a digest. Looking like a SHA is a weak signal; only a commit found by
// ImageCommitMatch links anything.
func CommitPrefix(tag string) (string, bool) {
	m := leadingCommitRE.FindStringSubmatch(tag)
	if m == nil {
		m = commitShapedRE.FindStringSubmatch(tag)
	}
	if m == nil || !strings.ContainsAny(m[1], "abcdef") || strings.HasPrefix(strings.ToLower(tag), "sha256") {
		return "", false
	}
	return m[1], true
}

// CommitShapedTag reports whether an image tag could be a git commit SHA.
func CommitShapedTag(tag string) bool {
	_, ok := CommitPrefix(tag)
	return ok
}

// StrongCommitPrefix is the prefix length from which a lone commit match is
// graded medium. A 7-character prefix is 28 bits: across an organisation's
// repositories and their histories a chance match is rare but real (git itself
// lengthens abbreviations as repositories grow), so a shorter tag links at low
// confidence. 10 characters is 40 bits.
const StrongCommitPrefix = 10

// ImageTagCandidate is a container image whose tag is commit-shaped and has no
// current commit check.
type ImageTagCandidate struct {
	ImageID string
	// Path is the tag-free image path (NormalizeImageRef).
	Path string
	Tag  string
	// PushedAt is when the registry received the image; zero when unknown.
	PushedAt time.Time
	// Revision and SourceRepo are the commit and repository the image's own
	// OCI manifest annotations name (declared_image_source of origin
	// annotation), "" when it names none. A revision is checked like a tag:
	// it links only when GitHub finds that commit in exactly that repository.
	Revision, SourceRepo string
}

// MetaImageBuildCoverage is the github_repo metadata key saying whether the
// repository's files were read for the image paths they name (the GitHub
// collector's declared_image_build coverage).
const MetaImageBuildCoverage = "declared_image_build_coverage"

// RepoImageCoverage counts one connector's repositories of the latest listing,
// other than archived ones, by whether their files were read for image paths.
// An image no repository names proves nothing while Partial or Unread is above
// zero.
type RepoImageCoverage struct {
	Read    uint64
	Partial uint64
	Unread  uint64
}

// add counts n repositories carrying coverage. Anything but a known value, an
// empty one included, is unread.
func (c *RepoImageCoverage) add(coverage string, n uint64) {
	switch coverage {
	case "complete":
		c.Read += n
	case "partial":
		c.Partial += n
	case "not_collected_archived":
	default:
		c.Unread += n
	}
}

// ImageTag splits an image reference into its tag-free path and its tag ("" when
// it has none).
func ImageTag(ref string) (path, tag string) {
	repository, tag := splitImageName(ref)
	return NormalizeImageRef(repository), tag
}
