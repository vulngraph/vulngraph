package mcp

import (
	"regexp"
	"strings"
)

// liveRegionPattern is an AWS region name: us-east-1, eu-west-1,
// us-gov-west-1, ap-southeast-2. A live read takes a region from a caller,
// so anything else is refused before it reaches an SDK endpoint name.
var liveRegionPattern = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-\d$`)

// validLiveRegion reports whether region is an AWS region name.
func validLiveRegion(region string) bool {
	return liveRegionPattern.MatchString(region)
}

// liveARN is a parsed AWS ARN:
// arn:partition:service:region:account:resource.
type liveARN struct {
	Partition, Service, Region, Account, Resource string
}

// parseLiveARN splits an ARN; ok is false for anything that is not one.
// IAM and S3 ARNs have an empty region, S3 an empty account as well.
func parseLiveARN(s string) (liveARN, bool) {
	parts := strings.SplitN(s, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[1] == "" || parts[2] == "" || parts[5] == "" {
		return liveARN{}, false
	}
	return liveARN{Partition: parts[1], Service: parts[2], Region: parts[3], Account: parts[4], Resource: parts[5]}, true
}

// liveAccountPattern is a 12-digit AWS account id.
var liveAccountPattern = regexp.MustCompile(`^\d{12}$`)

// liveConnectorAccount is the AWS account a connector's live reads run in:
// the account of the role the read assumes (liveRole), else the account its
// config records (aws_account_id on an org child, account_id), else "" —
// unknown, as for a static key whose account was never recorded.
func liveConnectorAccount(cfg map[string]string) string {
	if role, _ := liveRole(cfg); role != "" {
		if a, ok := parseLiveARN(role); ok && liveAccountPattern.MatchString(a.Account) {
			return a.Account
		}
	}
	for _, k := range []string{"aws_account_id", "account_id"} {
		if v := strings.TrimSpace(cfg[k]); liveAccountPattern.MatchString(v) {
			return v
		}
	}
	return ""
}
