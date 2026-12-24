package aws

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// regionsFor returns the regions to scan. An explicit "regions" config (CSV)
// wins, each region once in its first position, less the ones the account
// has not opted in to (withoutDisabled); otherwise it enumerates the
// account's enabled regions via DescribeRegions, which without AllRegions
// lists only those, falling back to the single base "region" if enumeration
// returns nothing (e.g. unit tests, or a transient failure).
//
// The second return value is the DescribeRegions error when the returned list
// is a FALLBACK — not a real enumeration — rather than the account's true
// enabled-region set. A fallback list must never be read as "the missing
// regions hold nothing": the caller must flag the sweep partial and say why,
// or a silent shrink of the region set would look, in aggregate, like a full
// account enumeration.
func (c *Collector) regionsFor(ctx context.Context, cfg map[string]string) (regions []string, enumErr, err error) {
	if v := strings.TrimSpace(cfg["regions"]); v != "" {
		var out []string
		for r := range strings.SplitSeq(v, ",") {
			if r = strings.TrimSpace(r); r != "" && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
		if len(out) > 0 {
			return c.withoutDisabled(ctx, cfg, out), nil, nil
		}
	}

	client, base, err := c.newClient(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	out, err := client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil || out == nil || len(out.Regions) == 0 {
		if base == "" {
			return nil, nil, fmt.Errorf("regionsFor: no region configured and enumeration failed: %w", err)
		}
		// Only a genuine DescribeRegions error is a fallback that must flag
		// the sweep partial: it silently shrinks the region set out from
		// under the caller. A nil error with zero regions is the enumeration
		// legitimately succeeding at "nothing" (also the shape unit tests
		// use to opt out of multi-region enumeration) — that is not a
		// truncated read, so it is not flagged.
		return []string{base}, err, nil
	}
	regions = make([]string, 0, len(out.Regions))
	for _, r := range out.Regions {
		if n := awssdk.ToString(r.RegionName); n != "" && !slices.Contains(regions, n) {
			regions = append(regions, n)
		}
	}
	return regions, nil, nil
}

// withRegion returns a copy of cfg with the region overridden, so each region's
// clients (built from cfg via baseConfig) target that region.
func withRegion(cfg map[string]string, region string) map[string]string {
	out := make(map[string]string, len(cfg)+1)
	maps.Copy(out, cfg)
	out["region"] = region
	return out
}

// optInLookupRegion is where withoutDisabled asks for opt-in statuses when the
// connector names no base region: the home region of the configured regions'
// partition (globalRegionFor), which is enabled in every account of that
// partition and lists every region's status: us-east-1 commercially,
// us-gov-west-1 in GovCloud, cn-north-1 in China. A configured region itself
// would not do, as it may be one the account never enabled.
func optInLookupRegion(configured []string) string {
	return globalRegionFor(configured[0])
}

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
		lookupCfg = withRegion(cfg, optInLookupRegion(configured))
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

// excludedRegionsKey is the connector config key (connector.ConfigKeyExcludedRegions)
// naming the regions an admin dropped from the collection on purpose.
const excludedRegionsKey = "excluded_regions"

// withoutExcluded drops the regions an admin excluded. They are not read and
// nothing in them is marked complete, so their stored inventory is left
// alone; the connector records them as a coverage gap, not as unread.
func withoutExcluded(cfg map[string]string, regions []string) []string {
	var excluded []string
	for r := range strings.SplitSeq(cfg[excludedRegionsKey], ",") {
		if r = strings.TrimSpace(r); r != "" {
			excluded = append(excluded, r)
		}
	}
	if len(excluded) == 0 {
		return regions
	}
	kept := make([]string, 0, len(regions))
	for _, r := range regions {
		if !slices.Contains(excluded, r) {
			kept = append(kept, r)
		}
	}
	return kept
}
