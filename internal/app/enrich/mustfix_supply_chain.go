package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// supplyChainContained decides a package whose resolved lineages found no
// internet path. Contained needs every deploy path read: the runtime lineage
// (images and hosts) resolved, and the repository lineage read in full, since
// a repository that declares the package may deploy it somewhere the runtime
// lineage does not see. A distro package (asset.RuntimeOnlyPackage) has no
// such path, so it is contained on the runtime lineage alone, and the reason
// says so. Any other package with the repository SBOMs unread is blank: its
// exposure is unknown, which the finding context reports too.
func supplyChainContained(ctx context.Context, f finding.Finding, scReach SupplyChainReachProvider) (class, reason string) {
	read := false
	if scReach != nil {
		if ok, err := scReach.RepoSBOMFullyRead(ctx); err == nil {
			read = ok
		}
	}
	switch {
	case read:
		return MustFixContained, "package is deployed but not internet-reachable — internal/lateral risk only"
	case asset.RuntimeOnlyPackage(f.ResourceID):
		return MustFixContained, runtimeLineageContainedDetail
	}
	return "", ""
}

// runtimeLineageContainedDetail is the contained reason that rests on the
// runtime lineage alone, with the repository SBOM lineage unread.
const runtimeLineageContainedDetail = "distro package runs only on workloads with no modeled internet path — this rests on the runtime lineage (the container images and VMs that run it); the repository SBOM lineage is unread, and a distro package ships through images and hosts, not repository manifests — internal/lateral risk only"
