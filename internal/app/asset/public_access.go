package asset

// The public-access verdicts PublicAccessOf returns: observed public access, or
// configuration that permits it without proving it. "" is neither.
const (
	PublicAccessObserved = "observed"
	PublicAccessPossibly = "possible"
)

// PublicAccessOf is the one rule for whether public access to a resource is
// observed or only possible. Every surface that says so (the must-fix reason,
// the exposure score factor, the finding page's pills and badge, the Findings
// list badge and the package exposure line) derives its word from it.
//
// exposureCheck is a current exposure finding on the resource whose check saw
// a public endpoint or grant; tier is the resource's exposure tier (Service.
// ExposureAssess), meaningful only when tierKnown. The exposure rules weigh
// what guards the endpoint, so a tier they grade possible stays possible even
// when a check saw the endpoint: an internet-facing load balancer whose
// listeners no rule confirms open is possible, not observed. A confirmed tier
// is observed on its own. An unread tier leaves the check's own observation
// standing, since nothing graded it down.
func PublicAccessOf(exposureCheck bool, tier string, tierKnown bool) string {
	switch {
	case tierKnown && tier == PublicAccessPossible:
		return PublicAccessPossibly
	case exposureCheck, tierKnown && tier == PublicAccessConfirmed:
		return PublicAccessObserved
	}
	return ""
}
