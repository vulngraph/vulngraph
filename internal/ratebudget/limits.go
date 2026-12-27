package ratebudget

import "strings"

// awsIAM is the one budget the split AWS sweep needs today. Units are one
// per region, and AWS throttles per account, per Region, per API, so two
// units share a key only for a global API: every region's unit lists the
// account's IAM instance profiles beside the global services unit's IAM
// reads. IAM's control plane is a single endpoint per account with low
// request quotas; this is a conservative share of it.
var awsIAM = Limit{Rate: 15, Burst: 30}

// A GitHub installation token is shared by every repository batch of a split
// sync. GitHub's secondary limits allow 900 REST points a minute per token (a
// GET is one) and 2,000 GraphQL points a minute, a query costing several. One
// job alone paces itself at 840 REST requests a minute (the collector's
// restPacePerMinute); these keep every batch of one installation together
// there.
var (
	githubREST    = Limit{Rate: 14, Burst: 30}
	githubGraphQL = Limit{Rate: 4, Burst: 8}
)

// LimitFor is the budget of key ("aws/<account>/<service>/<region>",
// "github/<installation>/<core|graphql>"), and whether it has one. A key
// without one is not paced at all: pacing an API no two jobs share would only
// make a sync slower than it is today.
func LimitFor(key string) (Limit, bool) {
	parts := strings.Split(key, "/")
	switch {
	case len(parts) >= 3 && parts[0] == "aws" && strings.EqualFold(parts[2], "iam"):
		return awsIAM, true
	case len(parts) == 3 && parts[0] == "github" && parts[2] == "core":
		return githubREST, true
	case len(parts) == 3 && parts[0] == "github" && parts[2] == "graphql":
		return githubGraphQL, true
	}
	return Limit{}, false
}

// leaseSize is how many tokens a process takes per Postgres round trip: a
// quarter of a second's worth, at least one, so a lease never holds back
// more than a fraction of what the other workers could use.
func leaseSize(lim Limit) float64 {
	return max(1, float64(int(lim.Rate/4)))
}
