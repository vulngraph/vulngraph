package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func imageSupplyChainMustFix(ctx context.Context, f finding.Finding, sc SupplyChainReachProvider) (string, string) {
	if isMaliciousPackage(f) {
		return MustFixElevated, maliciousPackageEvidence
	}
	if reason, ok := advisoryDownrated(f); ok {
		return MustFixRoutine, reason
	}
	if platform := advisoryPlatform(f); platform != "" && !f.KnownExploited {
		return "", "unknown: the advisory applies only to " + platform + " hosts, and the image operating system is not recorded, so whether it is exploitable here is unmeasured"
	}
	if f.KnownExploited {
		if reason, downrated := kevDistroDownrated(f); downrated {
			return MustFixElevated, reason
		}
	}
	images, ok := sc.(ImageDeployProvider)
	if !ok {
		if f.KnownExploited {
			return MustFixElevated, "known-exploited (KEV) vulnerable image — where it runs is unknown (image deployment lineage unavailable), so its reach is unmeasured; held at elevated until a deployment is observed"
		}
		return "", "unknown: the image deployment lineage was not available"
	}
	deployed, exposed, truncated, proven, state, err := images.ImageDeploy(ctx, f.ResourceID)
	if err != nil {
		if f.KnownExploited {
			return MustFixElevated, "known-exploited (KEV) vulnerable image — where it runs is unknown (image deployment lineage could not be read), so its reach is unmeasured; held at elevated until a deployment is observed"
		}
		return "", "unknown: the image deployment lineage could not be read"
	}
	if f.KnownExploited {
		if exposed {
			return MustFixElevated, "known-exploited vulnerability in an image running on a workload with a modeled internet path"
		}
		return MustFixElevated, "known-exploited vulnerable image; investigate its deployment and internal exposure"
	}
	if exposed {
		return MustFixElevated, "vulnerable image runs on a workload with a modeled internet path"
	}
	if state == asset.DeployAbsent {
		return MustFixRoutine, "image is absent from every inventoried container runtime"
	}
	if deployed && !truncated && proven {
		return MustFixContained, "vulnerable image runs only on inventoried workloads without a modeled internet path"
	}
	return "", "unknown: the image is not known to run, or its runtime lineage is incomplete"
}

// supplyChainMustFix classifies must-fix urgency for a package finding.
// A package purl carries no reachKnown/blast/controlled facts of its own, so this
// weighs deployment exposure. Any internet-exposed
// deployment target is enough to earn "elevated" (a package finding has no
// KEV/privesc exploitability axis of its own to also require — the CVE/dependency
// scanner's own severity already carries that signal).
//
// TWO INDEPENDENT PATHS reach a package, and a package needs only one of them:
//
//   - the IMAGE path (reach): imagevuln emits a real package asset per purl plus a
//     runs_package edge, and containment inheritance (graphschema.InheritEdgeTypes)
//     gives that node the hop count of whatever workload runs its image. This is
//     the ONLY path that can ever work for an OS package — an apk/deb inside a base
//     image has no dependent repo and no SBOM entry to walk. A VM's SSM/OS Config
//     inventory emits the same runs_package edge from the VM, so this path also
//     carries a VM's own hop count onto the packages installed on it.
//   - the REPO path (scReach): package ← depends_on ← repo → deploys_to → workload,
//     the original SBOM traversal. It is the only path for a language dependency
//     declared in a manifest but not yet present in a scanned image.
//
// Consulting only the repo path would leave every OS-package (image-only)
// finding blank: `!anyDeployed` would return before any image evidence was
// considered.
//
// Fail-open: a nil provider, a lookup error, or "can't
// determine deployment at all" leaves the class blank rather than guessing at
// urgency. Positive exposure from EITHER path wins; "contained" requires that at
// least one path positively resolved and neither found exposure.
//
// EXCEPTION: a confirmed malicious package (isMaliciousPackage) never reaches
// this deploy-exposure logic at all — see the early return below. Deployment
// and reachability are the wrong axis for install-time compromise; do not
// "fix" this a second time by adding another reachability gate here.
func supplyChainMustFix(ctx context.Context, f finding.Finding, scReach SupplyChainReachProvider, reach ReachProvider) (class, reason string) {
	// Installation or a build can execute a malicious dependency before any
	// deployment. The inventory match warrants investigation even when the
	// graph has no deployment or reach evidence.
	if isMaliciousPackage(f) {
		return MustFixElevated, maliciousPackageEvidence
	}
	// Exposure says an attacker could reach the package, not that the CVE is a
	// vulnerability in what it ships. A DISPUTED CVE, or one the distribution
	// rates unimportant/negligible, is never elevated on exposure unless it is
	// known-exploited.
	if reason, ok := advisoryDownrated(f); ok {
		return MustFixRoutine, reason
	}
	// A package run only by inventoried VMs is classified once, per fleet, on
	// the host: grading the package node too would put the same hosts in the
	// worklist twice, the package copy capped below must-fix. A failed check
	// falls through to the package's own evidence rather than demote on a guess.
	if scReach != nil {
		if canonical, instances, err := scReach.FleetCanonical(ctx, f); err == nil && canonical {
			return MustFixRoutine, fleetCanonicalDetail(instances)
		}
	}
	// An advisory limited to one operating system applies only where the
	// package runs on it, which no producer records: unknown, neither urgent
	// on exposure nor routine.
	if platform := advisoryPlatform(f); platform != "" && !f.KnownExploited {
		return "", platformUnknownReason(platform)
	}

	imageKnown, imageExposed := false, false
	if reach != nil {
		if hops, ok, err := reach.InternetHops(ctx, f.ResourceID); err == nil && ok {
			imageKnown = true
			imageExposed = hops >= 0 && hops <= maxMustFixHops
		}
	}

	repoKnown, repoExposed, repoTruncated, lineageErr := false, false, false, error(nil)
	if scReach != nil {
		anyDeployed, anyExposed, truncated, err := scReach.PackageDeployExposure(ctx, f.ResourceID)
		if lineageErr = err; err == nil && anyDeployed {
			repoKnown = true
			repoExposed = anyExposed
			repoTruncated = truncated
		}
	}

	switch {
	case imageExposed:
		// The package node inherits the hop count of whatever runs it — an image's
		// pod or, since VMs have an inventory, the VM itself — so the reason
		// must not claim which.
		return MustFixElevated, "vulnerable package runs on a workload with a modeled internet path (container image or VM)"
	case repoExposed:
		return MustFixElevated, "vulnerable package deployed to a workload with a modeled internet path (supply-chain lineage)"
	case f.KnownExploited && (imageKnown || repoKnown):
		// Same rule classifyMustFix applies: no internet path says how an
		// attacker would get in, and for a KEV one already can from any foothold.
		return MustFixElevated, "known-exploited (KEV) vulnerable package — exploitable from any internal foothold whatever its internet exposure"
	case repoTruncated:
		// The lineage walk hit a fan-out cap: "no exposure among the first N" is
		// a sample, not the "not internet-reachable" containment claims.
		return "", unknownLineageTruncated
	case imageKnown || repoKnown:
		return supplyChainContained(ctx, f, scReach)
	case f.KnownExploited:
		return MustFixElevated, kevDeployUnknownDetail
	}
	return "", unresolvedDeploymentReason(ctx, f, scReach, lineageErr)
}
