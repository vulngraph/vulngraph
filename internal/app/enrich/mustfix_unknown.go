package enrich

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A blank must-fix class is unknown, never clean, and always says why: an
// analyst reading it learns which evidence would decide it.

// unknownNoResource and unknownNoEvidence are the reasons a blank class
// carries when no resource was named, or when the classifier that left it blank
// (a fail-open branch, a panic) gave none: a blank class always says why.
const (
	unknownNoResource = "unknown: the finding names no resource, so nothing about its reach can be read"
	unknownNoEvidence = "unknown: the evidence this finding's urgency rests on (its resource's reach, exposure or deployment) was not available, so no class was given"
)

// unknownThreatBelowFloor is the reason for a threat detection whose family
// and severity earn no alerting floor (threatNotRoutine): the classifier read
// its resource and reached routine, which a threat detection contradicts, and
// nothing else decides how urgent it is.
const unknownThreatBelowFloor = "unknown: a behavioral threat detection whose family and severity earn no alerting floor; routine is not a valid verdict for a threat, and nothing else decides how urgent it is"

// threatCoverageReason is the reason for a threat source's coverage finding:
// it records a read that failed or a resource missing from inventory, not a
// detection, so nothing about its resource decides how urgent it is, and what
// the gap hides is unmeasured.
func threatCoverageReason(f finding.Finding) string {
	if regions := f.Metadata["guardduty_unread_regions"]; regions != "" {
		return "unknown: GuardDuty could not be listed in full in " + regions + ", so threats there are unmeasured; this records a read that failed, not a threat detection"
	}
	return "unknown: this records a gap in what " + f.Source + " could read or inventory, not a threat detection, so what the gap hides is unmeasured"
}

// statedReason is reason, or unknownNoEvidence for a blank class without one.
func statedReason(class, reason string) string {
	if class == "" && reason == "" {
		return unknownNoEvidence
	}
	return reason
}

// Reasons a package finding's urgency is unknown. A blank class always says
// why, so an analyst knows which evidence would decide it. They avoid the
// words "internet", "modeled internet path" and "internet-exposed": those
// phrases are what ReachabilityEvidenced and a free-text search read as reach
// evidence, and an unknown is none.
const (
	unknownDeploymentDetail = "unknown: where this package runs was not resolved — no container image, VM or repository lineage reaches it, so whether anything reachable from outside runs it is unmeasured"
	unknownLineageTruncated = "unknown: the deployment lineage walk stopped at its fan-out cap, so finding none of the workloads it read reachable from outside is a sample, not containment"
)

// unknownLineageUnread is the reason when the deployment lineage read
// failed: nothing was learned about where the package runs, which is not
// "no lineage reaches it".
const unknownLineageUnread = "unknown: the package's deployment lineage could not be read, so where it runs is unmeasured"

// unresolvedDeploymentReason is why a package's deployment is unknown: the
// lineage could not be read (lineageErr, or a failed image count), or was not
// wired; the images it ships in, none known to run; else that no lineage
// reaches it.
func unresolvedDeploymentReason(ctx context.Context, f finding.Finding, scReach SupplyChainReachProvider, lineageErr error) string {
	switch {
	case scReach == nil:
		return unknownLineageUnavailable
	case lineageErr != nil:
		return unknownLineageUnread
	}
	n, atLeast, err := scReach.PackageImages(ctx, f.ResourceID)
	switch {
	case err != nil:
		return unknownLineageUnread
	case n > 0:
		return unknownImagesNotRunning(n, atLeast)
	}
	return unknownDeploymentDetail
}

// unknownImagesNotRunning is the reason for a package shipped in images no
// workload is known to run: the Where card names those images, so "no image
// lineage reaches it" contradicted it.
func unknownImagesNotRunning(images int, atLeast bool) string {
	n := fmt.Sprintf("%d", images)
	if atLeast {
		n = "at least " + n
	}
	noun := "container images"
	if images == 1 && !atLeast {
		noun = "container image"
	}
	return "unknown: shipped in " + n + " " + noun + ", none known to run, so whether anything reachable from outside runs it is unmeasured"
}
