package aws

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
)

// UsageQuantityMetric is the Cost Explorer metric for the amount of usage (an
// EC2 usage type's instance-hours, a Bedrock usage type's tokens or units),
// collected beside CostMetric for the security usage families.
const UsageQuantityMetric = "UsageQuantity"

// Usage families: the services the security spend rules read by usage type.
// Each is one Cost Explorer query, filtered to its services.
const (
	UsageFamilyEC2     = "ec2_compute"
	UsageFamilyBedrock = "bedrock"
)

// EC2ComputeService is Cost Explorer's SERVICE value for EC2 instance usage
// (instance-hours by instance type). EBS, data transfer and NAT are under
// "EC2 - Other" and are not read.
const EC2ComputeService = "Amazon Elastic Compute Cloud - Compute"

// UsageEntry is one (linked account, usage type, date) row of a usage family.
// The usage type carries the region (its billing prefix) and, for EC2, the
// instance type; costdata parses both.
type UsageEntry struct {
	AccountID string
	Family    string
	UsageType string
	CostUSD   float64
	UsageQty  float64
	Date      time.Time
}

// FetchSecurityUsage reads the daily CostMetric and UsageQuantity of the days
// from start through end (inclusive, UTC dates) for the security usage
// families, grouped by LINKED_ACCOUNT and USAGE_TYPE, without the
// CostExcludedRecordTypes. It makes one paginated GetCostAndUsage query for
// EC2 compute, and one for Bedrock only when bedrockServices (the Bedrock
// SERVICE values the service query returned) is not empty: with no Bedrock
// service in the account's spend there is nothing to group, and the query
// would be billed for an empty answer. Both use ce:GetCostAndUsage, the
// permission cost collection already needs.
func FetchSecurityUsage(ctx context.Context, cfg awssdk.Config, start, end time.Time, bedrockServices []string) ([]UsageEntry, error) {
	client := costexplorer.NewFromConfig(cfg, func(o *costexplorer.Options) { o.HTTPClient = withSlowReads(o.HTTPClient) })
	// Cost Explorer's end date is exclusive.
	return fetchSecurityUsage(ctx, client, start.Format(time.DateOnly), end.AddDate(0, 0, 1).Format(time.DateOnly), bedrockServices)
}

func fetchSecurityUsage(ctx context.Context, client ceAPI, start, end string, bedrockServices []string) ([]UsageEntry, error) {
	out, err := fetchUsageFamily(ctx, client, start, end, UsageFamilyEC2, []string{EC2ComputeService})
	if err != nil {
		return nil, fmt.Errorf("FetchSecurityUsage: %w", err)
	}
	if len(bedrockServices) == 0 {
		return out, nil
	}
	bedrock, err := fetchUsageFamily(ctx, client, start, end, UsageFamilyBedrock, bedrockServices)
	if err != nil {
		return nil, fmt.Errorf("FetchSecurityUsage: %w", err)
	}
	return append(out, bedrock...), nil
}

func usageInput(start, end string, services []string) *costexplorer.GetCostAndUsageInput {
	return &costexplorer.GetCostAndUsageInput{
		TimePeriod: &cetypes.DateInterval{
			Start: awssdk.String(start),
			End:   awssdk.String(end),
		},
		Granularity: cetypes.GranularityDaily,
		GroupBy: []cetypes.GroupDefinition{
			{Type: cetypes.GroupDefinitionTypeDimension, Key: awssdk.String("LINKED_ACCOUNT")},
			{Type: cetypes.GroupDefinitionTypeDimension, Key: awssdk.String("USAGE_TYPE")},
		},
		Metrics: []string{CostMetric, UsageQuantityMetric},
		Filter: &cetypes.Expression{And: []cetypes.Expression{
			{Not: &cetypes.Expression{Dimensions: &cetypes.DimensionValues{
				Key:    cetypes.DimensionRecordType,
				Values: CostExcludedRecordTypes,
			}}},
			{Dimensions: &cetypes.DimensionValues{
				Key:    cetypes.DimensionService,
				Values: services,
			}},
		}},
	}
}

// UsageMaxPages caps the pages one usage family query reads. AWS bills each
// page ($0.01), so the cap bounds a connector's worst case: two families ×
// UsageMaxPages pages × about four collections a day. A query that needs more
// is not stored at all (ErrUsagePageCap): partial usage would read as a
// complete baseline.
const UsageMaxPages = 10

// ErrUsagePageCap is returned when a usage query has more than UsageMaxPages
// pages.
var ErrUsagePageCap = errors.New("cost explorer usage answer exceeds the page cap")

func fetchUsageFamily(ctx context.Context, client ceAPI, start, end, family string, services []string) ([]UsageEntry, error) {
	input := usageInput(start, end, services)
	var entries []UsageEntry
	for page := 1; ; page++ {
		if page > UsageMaxPages {
			return nil, fmt.Errorf("%s: %w (%d pages)", family, ErrUsagePageCap, UsageMaxPages)
		}
		out, err := client.GetCostAndUsage(ctx, input)
		if err != nil {
			return nil, fmt.Errorf("%s: GetCostAndUsage: %w", family, err)
		}
		for _, result := range out.ResultsByTime {
			if result.TimePeriod == nil {
				continue
			}
			date, err := time.Parse(time.DateOnly, awssdk.ToString(result.TimePeriod.Start))
			if err != nil {
				return nil, fmt.Errorf("%s: parse date %q: %w", family, awssdk.ToString(result.TimePeriod.Start), err)
			}
			for _, group := range result.Groups {
				e, err := usageEntry(group, family, date)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", family, err)
				}
				entries = append(entries, e)
			}
		}
		if lastPage(out.NextPageToken) {
			return entries, nil
		}
		if err := checkTokenAdvanced(input.NextPageToken, out.NextPageToken); err != nil {
			return nil, fmt.Errorf("%s: %w", family, err)
		}
		input.NextPageToken = out.NextPageToken
	}
}

// usageEntry reads one group. A group missing a key or either metric cannot
// be attributed, so it fails the fetch rather than vanishing from a baseline.
func usageEntry(group cetypes.Group, family string, date time.Time) (UsageEntry, error) {
	if len(group.Keys) < 2 {
		return UsageEntry{}, fmt.Errorf("a group on %s has %d keys, want linked account and usage type", date.Format(time.DateOnly), len(group.Keys))
	}
	account, usageType := group.Keys[0], group.Keys[1]
	cost, err := metricAmount(group, CostMetric)
	if err != nil {
		return UsageEntry{}, fmt.Errorf("%q in account %s: %w", usageType, account, err)
	}
	qty, err := metricAmount(group, UsageQuantityMetric)
	if err != nil {
		return UsageEntry{}, fmt.Errorf("%q in account %s: %w", usageType, account, err)
	}
	return UsageEntry{AccountID: account, Family: family, UsageType: usageType, CostUSD: cost, UsageQty: qty, Date: date}, nil
}

func metricAmount(group cetypes.Group, name string) (float64, error) {
	m, ok := group.Metrics[name]
	if !ok || m.Amount == nil {
		return 0, fmt.Errorf("no %s", name)
	}
	v, err := strconv.ParseFloat(awssdk.ToString(m.Amount), 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	return v, nil
}
