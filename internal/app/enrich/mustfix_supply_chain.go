package enrich

import (
	"context"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// supplyChainContained decides a package whose resolved lineages found no
// internet path. Contained needs every place the package runs and every path
// it could deploy by to have been read:
//
//   - the package is deployed and its walk found every place it runs
//     (asset.RuntimeProven: untruncated, and for an image every container
//     runtime inventoried). An image no workload runs is not "deployed but
//     not reachable", and a package on an inventoried ECS service may also
//     run on an EKS cluster nothing inventories;
//   - the repository lineage was read in full, since a repository that
//     declares the package may deploy it somewhere the runtime lineage does
//     not see. A distro package (asset.RuntimeOnlyPackage) has no such path,
//     so it stands on the runtime lineage alone, and the reason says so.
//
// Anything less is blank: its exposure is unknown, which the finding context
// reports by the same rule (respond rollUpExposure).
func supplyChainContained(ctx context.Context, f finding.Finding, scReach SupplyChainReachProvider) (class, reason string) {
	if scReach == nil {
		return "", unknownLineageUnavailable
	}
	proven, err := scReach.PackageRuntimeProven(ctx, f.ResourceID)
	switch {
	case err != nil:
		return "", unknownRuntimeUnread
	case !proven:
		return "", unknownRuntimeIncomplete
	}
	read, err := scReach.RepoSBOMFullyRead(ctx)
	switch {
	case err == nil && read:
		return MustFixContained, containedRepoReadDetail
	case asset.RuntimeOnlyPackage(f.ResourceID):
		return MustFixContained, runtimeLineageContainedDetail
	}
	return "", unknownRepoLineageUnread
}

// Reasons a deployed package's containment is unknown.
const (
	unknownLineageUnavailable = "unknown: the supply-chain lineage was not available to this assessment, so where the package runs is unmeasured"
	unknownRuntimeUnread      = "unknown: the package's runtime lineage could not be read this time, so where it runs is unmeasured"
	unknownRuntimeIncomplete  = "unknown: no workload known to run the package is reachable from outside, but not every place it runs was read (a container runtime without a workload inventory, an image no workload is known to run, or a truncated walk), so that is not containment"
	unknownRepoLineageUnread  = "unknown: no workload known to run the package is reachable from outside, but the repository SBOM lineage is unread, and a language package can deploy through a repository the runtime lineage does not see"
)

// containedRepoReadDetail is the contained reason that rests on every
// repository SBOM having been read.
const containedRepoReadDetail = "package is deployed but not internet-reachable — internal/lateral risk only"

// repoSBOMCoverageReasons are the must-fix reasons whose class turns on
// whether every repository SBOM was read: a coverage change re-classifies
// only these. Every other reason was decided before coverage was consulted.
var repoSBOMCoverageReasons = []string{containedRepoReadDetail, unknownRepoLineageUnread}

// RepoSBOMCoverageReasons returns those reasons, for a reader that selects
// the findings whose fingerprint carries repository SBOM coverage.
func RepoSBOMCoverageReasons() []string { return slices.Clone(repoSBOMCoverageReasons) }

// RestsOnRepoSBOMCoverage reports whether a stored must-fix reason is one a
// repository SBOM coverage change could move. A prefix match, since a reason
// may carry a suffix appended after classification.
func RestsOnRepoSBOMCoverage(reason string) bool {
	return reason != "" && slices.ContainsFunc(repoSBOMCoverageReasons, func(r string) bool { return strings.HasPrefix(reason, r) })
}

// runtimeLineageContainedDetail is the contained reason that rests on the
// runtime lineage alone, with the repository SBOM lineage unread.
const runtimeLineageContainedDetail = "distro package runs only on workloads with no modeled internet path, every container runtime inventoried — this rests on the runtime lineage (the container images and VMs that run it); the repository SBOM lineage is unread, and a distro package ships through images and hosts, not repository manifests — internal/lateral risk only"
