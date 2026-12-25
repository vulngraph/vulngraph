package aws

import (
	"context"
	"fmt"
	"strconv"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
)

// CostMetric is the Cost Explorer metric collected: amortized cost, so usage a
// Savings Plan or Reserved Instance covers is counted at its effective rate
// and the commitment's fees are spread over its term.
const CostMetric = "AmortizedCost"

// CostExcludedRecordTypes are left out of the collected cost: credits and
// refunds arrive in lumps unrelated to the day's resources, and tax is not
// resource spend. Usage, commitment-covered usage and fees, Support and other
// charges are kept.
var CostExcludedRecordTypes = []string{"Credit", "Refund", "Tax"}

// CostEntry is one (linked account, service, date, cost) row returned by the
// Cost Explorer API. AccountID is the AWS account the spend belongs to: in an
// organization's management account Cost Explorer answers for every member, so
// the account, not the connector that asked, identifies the spend.
type CostEntry struct {
	AccountID string
	Service   string
	CostUSD   float64
	Date      time.Time
}

// ceAPI is the slice of the Cost Explorer SDK the collector uses.
type ceAPI interface {
	GetCostAndUsage(context.Context, *costexplorer.GetCostAndUsageInput, ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error)
}

// FetchCostByService queries AWS Cost Explorer for the daily CostMetric of
// the last N days, grouped by SERVICE and LINKED_ACCOUNT, without the
// CostExcludedRecordTypes.
func FetchCostByService(ctx context.Context, cfg awssdk.Config, days int) ([]CostEntry, error) {
	if days < 1 {
		days = 7
	}

	now := time.Now().UTC()
	start := now.AddDate(0, 0, -days).Format("2006-01-02")
	end := now.Format("2006-01-02")

	client := costexplorer.NewFromConfig(cfg, func(o *costexplorer.Options) { o.HTTPClient = withSlowReads(o.HTTPClient) })
	return fetchCostByService(ctx, client, start, end)
}

func costInput(start, end string) *costexplorer.GetCostAndUsageInput {
	return &costexplorer.GetCostAndUsageInput{
		TimePeriod: &cetypes.DateInterval{
			Start: awssdk.String(start),
			End:   awssdk.String(end),
		},
		Granularity: cetypes.GranularityDaily,
		GroupBy: []cetypes.GroupDefinition{
			{Type: cetypes.GroupDefinitionTypeDimension, Key: awssdk.String("SERVICE")},
			{Type: cetypes.GroupDefinitionTypeDimension, Key: awssdk.String("LINKED_ACCOUNT")},
		},
		Metrics: []string{CostMetric},
		Filter: &cetypes.Expression{
			Not: &cetypes.Expression{
				Dimensions: &cetypes.DimensionValues{
					Key:    cetypes.DimensionRecordType,
					Values: CostExcludedRecordTypes,
				},
			},
		},
	}
}

func fetchCostByService(ctx context.Context, client ceAPI, start, end string) ([]CostEntry, error) {
	input := costInput(start, end)

	var entries []CostEntry
	// Paginate: SERVICE × LINKED_ACCOUNT × daily can exceed one page, and
	// results past page 1 would otherwise be silently dropped from the totals.
	for {
		out, err := client.GetCostAndUsage(ctx, input)
		if err != nil {
			return nil, fmt.Errorf("FetchCostByService: GetCostAndUsage: %w", err)
		}
		for _, result := range out.ResultsByTime {
			if result.TimePeriod == nil {
				continue
			}
			date, err := time.Parse("2006-01-02", awssdk.ToString(result.TimePeriod.Start))
			if err != nil {
				return nil, fmt.Errorf("FetchCostByService: parse date %q: %w", awssdk.ToString(result.TimePeriod.Start), err)
			}
			for _, group := range result.Groups {
				// A group missing a key or the metric is an answer we cannot
				// attribute: failing the fetch keeps it from vanishing from
				// the totals unnoticed.
				if len(group.Keys) < 2 {
					return nil, fmt.Errorf("FetchCostByService: a group on %s has %d keys, want service and linked account", date.Format(time.DateOnly), len(group.Keys))
				}
				service, account := group.Keys[0], group.Keys[1]
				metric, ok := group.Metrics[CostMetric]
				if !ok || metric.Amount == nil {
					return nil, fmt.Errorf("FetchCostByService: no %s for %q in account %s", CostMetric, service, account)
				}
				amount, err := strconv.ParseFloat(awssdk.ToString(metric.Amount), 64)
				if err != nil {
					return nil, fmt.Errorf("FetchCostByService: parse amount for %q: %w", service, err)
				}
				entries = append(entries, CostEntry{
					AccountID: account,
					Service:   service,
					CostUSD:   amount,
					Date:      date,
				})
			}
		}
		if lastPage(out.NextPageToken) {
			break
		}
		if err := checkTokenAdvanced(input.NextPageToken, out.NextPageToken); err != nil {
			return nil, fmt.Errorf("fetchCostByService: %w", err)
		}
		input.NextPageToken = out.NextPageToken
	}
	return entries, nil
}
