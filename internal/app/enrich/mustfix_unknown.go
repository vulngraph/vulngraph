package enrich

// A blank must-fix class is unknown, never clean, and always says why: an
// analyst reading it learns which evidence would decide it.

// unknownNoResource and unknownNoEvidence are the reasons a blank class
// carries when no resource was named, or when the classifier that left it blank
// (a fail-open branch, a panic) gave none: a blank class always says why.
const (
	unknownNoResource = "unknown: the finding names no resource, so nothing about its reach can be read"
	unknownNoEvidence = "unknown: the evidence this finding's urgency rests on (its resource's reach, exposure or deployment) was not available, so no class was given"
)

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
