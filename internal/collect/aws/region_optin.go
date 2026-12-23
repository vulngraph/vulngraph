package aws

import (
	"context"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// notOptedIn is DescribeRegions' opt-in status for an opt-in region (such as
// me-south-1 or ap-east-1) the account has not enabled: it holds nothing the
// connector could read, and every call there is refused.
const notOptedIn = "not-opted-in"

// noEnabledRegionReason is the connector note for a sweep that had no region
// to read.
const noEnabledRegionReason = "none of the configured regions is enabled in this AWS account (opt-in status not-opted-in); no region was read"

// markNoEnabledRegion flags a sweep whose configured regions were all dropped
// by withoutDisabled: it read no region at all, which is not a clean sweep.
func markNoEnabledRegion(result *collect.Result) {
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, noEnabledRegionReason)
}

// withoutDisabled drops from a configured region list the regions the account
// has not opted in to, so they are not swept as if they were readable. They
// are excluded from coverage the way a region-deny SCP's region is: nothing in
// them is marked complete, so their stored inventory is left alone, and the
// log names them. A region whose status DescribeRegions does not report is
// kept, and when the lookup itself fails every configured region is swept,
// as before.
func (c *Collector) withoutDisabled(ctx context.Context, cfg map[string]string, configured []string) []string {
	lookupCfg := cfg
	if cfg["region"] == "" {
		lookupCfg = withRegion(cfg, configured[0])
	}
	client, _, err := c.newClient(ctx, lookupCfg)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("region opt-in status unread; sweeping every configured region")
		return configured
	}
	out, err := client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{AllRegions: awssdk.Bool(true)})
	if err != nil || out == nil {
		log.FromContext(ctx).Warn().Err(err).Msg("region opt-in status unread (check ec2:DescribeRegions); sweeping every configured region")
		return configured
	}
	disabled := map[string]bool{}
	for _, r := range out.Regions {
		if awssdk.ToString(r.OptInStatus) == notOptedIn {
			disabled[awssdk.ToString(r.RegionName)] = true
		}
	}
	kept := make([]string, 0, len(configured))
	var skipped []string
	for _, r := range configured {
		if disabled[r] {
			skipped = append(skipped, r)
			continue
		}
		kept = append(kept, r)
	}
	if len(skipped) > 0 {
		log.FromContext(ctx).Warn().Strs("regions", skipped).
			Msg("configured regions not enabled in this account (opt-in status not-opted-in); not read, and nothing in them is marked complete")
	}
	return kept
}
