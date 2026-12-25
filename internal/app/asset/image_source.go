package asset

// TypeDeclaredImageSource is the row recording the repository and commit a
// container image says it was built from, in its OCI
// org.opencontainers.image.source and .revision annotations (or labels).
// One row per image (ImageSourceID), written by the image scan. It is
// unverified lineage, never linked on its own word: whoever built the image
// set it, and a config label is inherited from the base image. It corroborates
// a tag commit link (the image_ownership rule's oci_source=agrees), and a
// manifest annotation's revision is checked against GitHub like a tag
// (ImageCommitViaRevision), which links only on a verified commit.
// A digest is immutable, so the row never changes: each rescan only refreshes
// it, and it ages out with the table's TTL. An image with no row names no
// repository, which is unknown, never "built from nothing".
const TypeDeclaredImageSource = "declared_image_source"

// Metadata keys of a declared_image_source row, beside the shared "target_id"
// (the image id) and "repo" ("owner/name").
const (
	// MetaImageSourceCommit is the commit the image names, "" when none.
	MetaImageSourceCommit = "commit"
	// MetaImageSourceOrigin is where the source came from: ImageSourceAnnotation
	// or ImageSourceLabel.
	MetaImageSourceOrigin = "source_origin"
)

// Origins of a declared_image_source row.
const (
	// ImageSourceAnnotation: a manifest annotation, this image's own.
	ImageSourceAnnotation = "annotation"
	// ImageSourceLabel: a config label only, which an image inherits from its
	// base when its own build sets none.
	ImageSourceLabel = "label"
)

// ImageSourceID is the declared_image_source row id of an image.
func ImageSourceID(imageID string) string {
	return TypeDeclaredImageSource + ":" + imageID
}
