package imagevuln

import (
	"io/fs"
	"regexp"
	"strings"
)

// The OCI image-spec pre-defined annotation keys for where an image was built
// from (https://github.com/opencontainers/image-spec/blob/main/annotations.md).
const (
	annotationSource   = "org.opencontainers.image.source"
	annotationRevision = "org.opencontainers.image.revision"
)

// Where an image's source repository came from.
const (
	// SourceOriginAnnotation: a manifest annotation, set for this image by
	// whoever built it.
	SourceOriginAnnotation = "annotation"
	// SourceOriginLabel: only a config label. Labels are inherited: an image
	// whose own build set none carries its base image's, so a label names a
	// repository the image may merely be built on.
	SourceOriginLabel = "label"
)

// githubSourceRE is the one source URL form an image is linked by: a GitHub
// repository, https or git+https, with an optional .git suffix or trailing
// slash. Anything else (another forge, a path inside the repository, a
// templated value) names no repository the graph holds.
var githubSourceRE = regexp.MustCompile(`^(?:git\+)?https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)

// revisionRE is a git commit: a full or abbreviated SHA-1, or a SHA-256.
var revisionRE = regexp.MustCompile(`^(?:[0-9a-f]{7,40}|[0-9a-f]{64})$`)

// SourceIdentity is the repository and commit an image says it was built from.
// Empty Repo: the image names no GitHub repository (unknown, never "none").
type SourceIdentity struct {
	// Repo is "owner/name", as GitHub spells it in the URL.
	Repo string
	// Revision is the commit, lowercase hex, "" when the image gives none or
	// one that is not a commit.
	Revision string
	// Origin is SourceOriginAnnotation or SourceOriginLabel.
	Origin string
}

// ImageSourced is implemented by an image view that can tell a manifest
// annotation from a config label. RegistryImageSource's view does.
type ImageSourced interface {
	ImageAnnotated
	ManifestAnnotation(key string) bool
}

// identifySource reads the image's source repository and commit. The values
// are attacker-controlled (anyone who can push an image sets them), so only a
// well-formed GitHub repository URL and a hex commit are kept, and the
// revision is kept only from the same place the source came from: a label's
// commit beside an annotation's repository may be the base image's.
func identifySource(root fs.FS) SourceIdentity {
	a, ok := root.(ImageSourced)
	if !ok {
		return SourceIdentity{}
	}
	ann := a.ImageAnnotations()
	m := githubSourceRE.FindStringSubmatch(strings.TrimSpace(ann[annotationSource]))
	if m == nil || m[2] == "." || m[2] == ".." {
		return SourceIdentity{}
	}
	id := SourceIdentity{Repo: m[1] + "/" + m[2], Origin: SourceOriginLabel}
	fromManifest := a.ManifestAnnotation(annotationSource)
	if fromManifest {
		id.Origin = SourceOriginAnnotation
	}
	if rev := strings.ToLower(strings.TrimSpace(ann[annotationRevision])); revisionRE.MatchString(rev) &&
		a.ManifestAnnotation(annotationRevision) == fromManifest {
		id.Revision = rev
	}
	return id
}
