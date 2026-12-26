package asset

import (
	"errors"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// ErrNoLocations is returned for an asset whose install locations are not
// defined: only packages and container images have them.
var ErrNoLocations = errors.New("asset: locations are defined for packages and container images only")

// MetaInRegistry is "true" on a container_image row a registry listing
// returned. Absent is unknown, never "not in a registry": a workload running an
// image says nothing about the registry it came from, and a listing that did
// not return a digest does not prove it absent (the listing and the workload
// are read at different moments, and a multi-arch image's platform digest may
// not be listed as its own image). MetaPushedAt is the push time that listing
// reported.
const (
	MetaInRegistry = "in_registry"
	MetaPushedAt   = "pushed_at"
)

// MetaRunningImageIDs is written on a workload whose running image set is
// incomplete: some running container resolved no digest. Its runs_image set is
// then not claimed complete, so its stored edges stay (the unresolved container
// may run one of them), and this key lists the images the sweep did resolve. A
// stored edge to any other image is an earlier deployment's or the unresolved
// container's, and which is unknown. Absent, every edge was re-read. It is a
// hashed key, unlike the running_images_complete claim marker, so the row is
// rewritten whenever the set changes. The runs_image registry entry declares
// it (graphschema ConfirmedBy), so the graph load applies the same rule.
const MetaRunningImageIDs = graphschema.RunningImageIDsKey

// unconfirmedRunner reports a runs_image edge from w to imageID that the
// workload's latest sweep did not re-read: w's image set is incomplete and
// imageID is not among the images it resolved.
func unconfirmedRunner(w Asset, imageID string) bool {
	return graphschema.UnconfirmedEdge("runs_image", w.Metadata, imageID)
}

const (
	// DefaultLocationImages and MaxLocationImages bound how many images one
	// locations read returns; a package shipped in more is reported truncated.
	DefaultLocationImages = 50
	MaxLocationImages     = 200

	// locationRunnerEdges bounds the runs_image edges read for one page of
	// images, and maxRunningShown the workloads listed per image.
	locationRunnerEdges = 2000
	maxRunningShown     = 10
	maxOtherRunners     = 1000
)

// LocationsFilter bounds one locations read. Limit 0 means DefaultLocationImages.
// AccountIn limits the answer to those accounts (estatescope); empty is no limit.
type LocationsFilter struct {
	Limit     int
	AccountIn []string
}

// Locations answers "where is this asset installed": the container images that
// ship a package, and for each image the workloads running it and the
// repositories that claim it. Images is empty only when the read found none.
type Locations struct {
	AssetID string
	Images  []InstalledImage
	// Truncated means the image list stopped at the limit: counts and accounts
	// describe the returned images only, never the whole estate.
	Truncated bool
	// RunningTruncated means the workload read stopped at its cap: an image
	// without workloads is then unknown, and running counts are lower bounds.
	RunningTruncated bool
	// RunningGap says why an image with no workload is not known to run on
	// nothing: the workload-inventory gap (WorkloadInventory.Gap) or a failed
	// inventory read. Empty when every image's running state is measured.
	RunningGap string
	// OtherRunners counts runners of the package that are not container images
	// (virtual machines, repositories), so the image list is not read as the
	// whole footprint. It is a count up to a cap (OtherRunnersAtLeast says it
	// stopped there) and is not read for an account-limited caller, because it
	// cannot be limited to their accounts (OtherRunnersKnown false).
	OtherRunners        int
	OtherRunnersKnown   bool
	OtherRunnersAtLeast bool
	// OwnersWithheld means repositories belong to no account, so an
	// account-limited caller is not shown them: owners are unread, not absent.
	OwnersWithheld bool
}

// AccountIDs returns the distinct accounts of the images, sorted.
func (l Locations) AccountIDs() []string {
	var accounts []string
	for _, im := range l.Images {
		if im.AccountID != "" && !slices.Contains(accounts, im.AccountID) {
			accounts = append(accounts, im.AccountID)
		}
	}
	slices.Sort(accounts)
	return accounts
}

// RunningImageCount counts the images with at least one running workload.
func (l Locations) RunningImageCount() int {
	n := 0
	for _, im := range l.Images {
		if im.RunningCount > 0 {
			n++
		}
	}
	return n
}

// InstalledImage is one container image, as an install location.
type InstalledImage struct {
	ID         string
	Repository string // image name without tag or digest
	Tag        string // empty when the image is known by digest alone
	Digest     string
	AccountID  string
	Region     string
	Provider   Provider
	// InRegistry and InRegistryKnown are true when a registry listing returned
	// the image. Otherwise both are false and the registry state is unknown:
	// nothing here proves an image absent from a registry.
	// InRegistryAsOf is set when the verdict was carried from an earlier
	// listing onto a row another writer wrote: when that listing read the image.
	InRegistry      bool
	InRegistryKnown bool
	InRegistryAsOf  string
	PushedAt        string
	// RunningCount is the number of live workloads with a fresh runs_image
	// edge to the image; Running lists the first few. RunningKnown is false
	// when the workload read was cut short and found none for this image.
	RunningCount int
	RunningKnown bool
	Running      []RunningWorkload
	// Owners are the repositories a defined_in edge ties the image to. Empty
	// means no evidence links one, which is unknown, not "unowned";
	// OwnerReason then says which evidence was looked for and what was not read.
	Owners      []ImageOwner
	OwnerReason string
}

// RunningWorkload is a workload (pod, ECS service, ...) running an image.
// Cluster is the ECS or Kubernetes cluster it runs in, empty when it runs in
// none or none is recorded; it is never a region.
type RunningWorkload struct {
	ID        string
	Type      string
	Name      string
	Cluster   string
	Namespace string
	AccountID string
}

// ImageOwner is a repository linked to an image. Provenance is the edge's own
// account of how it was derived; Confidence is its grade. Tag and
// SearchedRepos are set for a tag_commit link: the tag that is the commit,
// and how many repositories the search covered. Commit is the commit the link
// names, "" when it names none. OCISource is "agrees" when the image's own OCI
// source annotation names the same repository and commit (it corroborates a
// link; alone it never makes one).
type ImageOwner struct {
	ID            string
	Name          string
	Provenance    string
	Confidence    string
	Tag           string
	SearchedRepos string
	Commit        string
	OCISource     string
}

// splitImageName splits a container_image asset name ("registry/repo[:tag]")
// into repository and tag. A colon is a tag separator only after the last '/'.
func splitImageName(name string) (repository, tag string) {
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		return name[:i], name[i+1:]
	}
	return name, ""
}
