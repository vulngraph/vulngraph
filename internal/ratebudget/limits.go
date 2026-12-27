package ratebudget

import "strings"

// The budgets, by key. Each is below the provider's documented limit for one
// account, so the scope jobs of a connector together stay inside it.
var (
	// AWS throttles per account, per Region, per API. EC2's non-mutating
	// (Describe) bucket refills 20 a second from 100 ("Request throttling for
	// the Amazon EC2 API"); other services publish lower limits, around 10 to
	// 20 a second for their List and Describe calls.
	awsEC2     = Limit{Rate: 20, Burst: 60}
	awsDefault = Limit{Rate: 12, Burst: 30}
	// GitHub's secondary limits allow 900 REST points a minute per token
	// (a GET is one) and 2,000 GraphQL points a minute; a GraphQL query costs
	// several. The collector's own pacing keeps one job at 840 REST requests
	// a minute; these keep every job of one installation together there.
	githubREST    = Limit{Rate: 14, Burst: 30}
	githubGraphQL = Limit{Rate: 4, Burst: 8}
	// A key none of the above names: a provider without a documented limit.
	fallback = Limit{Rate: 10, Burst: 20}
)

// LimitFor is the budget of key ("aws/<account>/<service>/<region>",
// "github/<installation>/<core|graphql>").
func LimitFor(key string) Limit {
	parts := strings.Split(key, "/")
	switch {
	case parts[0] == "aws" && len(parts) >= 3 && strings.EqualFold(parts[2], "ec2"):
		return awsEC2
	case parts[0] == "aws":
		return awsDefault
	case parts[0] == "github" && parts[len(parts)-1] == "graphql":
		return githubGraphQL
	case parts[0] == "github":
		return githubREST
	}
	return fallback
}

// leaseSize is how many tokens a process takes per Postgres round trip: a
// quarter of a second's worth, at least one, so a lease never holds back
// more than a fraction of what the other workers could use.
func leaseSize(lim Limit) float64 {
	return max(1, float64(int(lim.Rate/4)))
}
