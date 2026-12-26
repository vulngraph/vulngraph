package aws

import (
	"context"
	"errors"
	"fmt"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/stretchr/testify/require"
)

func usageGroup(account, usageType, cost, qty string) cetypes.Group {
	return cetypes.Group{
		Keys: []string{account, usageType},
		Metrics: map[string]cetypes.MetricValue{
			CostMetric:          {Amount: awssdk.String(cost), Unit: awssdk.String("USD")},
			UsageQuantityMetric: {Amount: awssdk.String(qty), Unit: awssdk.String("Hrs")},
		},
	}
}

func TestFetchSecurityUsage_OneQueryPerFamilyFilteredByService(t *testing.T) {
	f := &fakeCE{pages: []*costexplorer.GetCostAndUsageOutput{
		{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-01", usageGroup("111111111111", "USE1-BoxUsage:p4d.24xlarge", "786.43", "24"))}, NextPageToken: awssdk.String("p2")},
		{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-02", usageGroup("222222222222", "BoxUsage:t3.micro", "0.25", "24"))}},
		{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-02", usageGroup("111111111111", "USW2-MP:USW2_InputTokenCount-Units", "120", "40000"))}},
	}}
	bedrock := []string{"Amazon Bedrock", "Claude 3.5 Sonnet (Amazon Bedrock Edition)"}
	got, err := fetchSecurityUsage(context.Background(), f, "2026-12-01", "2026-12-03", bedrock)
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, UsageEntry{AccountID: "111111111111", Family: UsageFamilyEC2, UsageType: "USE1-BoxUsage:p4d.24xlarge", CostUSD: 786.43, UsageQty: 24, Date: got[0].Date}, got[0])
	require.Equal(t, UsageFamilyEC2, got[1].Family)
	require.Equal(t, UsageFamilyBedrock, got[2].Family)
	require.InDelta(t, 40000, got[2].UsageQty, 1e-9)

	require.Len(t, f.got, 3, "EC2 pages twice, Bedrock once")
	ec2, page2, br := f.got[0], f.got[1], f.got[2]
	require.Equal(t, []string{CostMetric, UsageQuantityMetric}, ec2.Metrics)
	require.Equal(t, "LINKED_ACCOUNT", awssdk.ToString(ec2.GroupBy[0].Key))
	require.Equal(t, "USAGE_TYPE", awssdk.ToString(ec2.GroupBy[1].Key))
	require.Len(t, ec2.Filter.And, 2)
	require.Equal(t, CostExcludedRecordTypes, ec2.Filter.And[0].Not.Dimensions.Values, "credits, refunds and tax are excluded as in the service query")
	require.Equal(t, []string{EC2ComputeService}, ec2.Filter.And[1].Dimensions.Values)
	require.Equal(t, "p2", awssdk.ToString(page2.NextPageToken))
	require.Equal(t, bedrock, br.Filter.And[1].Dimensions.Values)
	require.Nil(t, br.NextPageToken, "a new family starts at its first page")
}

// No Bedrock service in the account's spend: the Bedrock query would be billed
// for an empty answer, so it is not made.
func TestFetchSecurityUsage_NoBedrockServiceSkipsItsQuery(t *testing.T) {
	f := &fakeCE{pages: []*costexplorer.GetCostAndUsageOutput{{}}}
	got, err := fetchSecurityUsage(context.Background(), f, "2026-12-01", "2026-12-03", nil)
	require.NoError(t, err)
	require.Empty(t, got)
	require.Len(t, f.got, 1)
}

func TestFetchSecurityUsage_UnattributableGroupIsAnError(t *testing.T) {
	for name, g := range map[string]cetypes.Group{
		"no usage type key": {Keys: []string{"111111111111"}},
		"no usage quantity": {Keys: []string{"111111111111", "BoxUsage:m5.large"}, Metrics: map[string]cetypes.MetricValue{CostMetric: {Amount: awssdk.String("1")}}},
		"no cost":           {Keys: []string{"111111111111", "BoxUsage:m5.large"}, Metrics: map[string]cetypes.MetricValue{UsageQuantityMetric: {Amount: awssdk.String("1")}}},
		"unparseable cost":  usageGroup("111111111111", "BoxUsage:m5.large", "x", "1"),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeCE{pages: []*costexplorer.GetCostAndUsageOutput{{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-01", g)}}}}
			_, err := fetchSecurityUsage(context.Background(), f, "2026-12-01", "2026-12-02", nil)
			require.Error(t, err)
		})
	}
}

func usagePages(n int, last bool) []*costexplorer.GetCostAndUsageOutput {
	var out []*costexplorer.GetCostAndUsageOutput
	for i := range n {
		p := &costexplorer.GetCostAndUsageOutput{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-01", usageGroup("111111111111", "BoxUsage:m5.large", "1", "1"))}}
		if !last || i < n-1 {
			p.NextPageToken = awssdk.String(fmt.Sprintf("p%d", i+2))
		}
		out = append(out, p)
	}
	return out
}

// Every page is billed, so a query stops at the cap and stores nothing: a
// partial answer would read as a complete baseline.
func TestFetchSecurityUsage_PageCap(t *testing.T) {
	f := &fakeCE{pages: usagePages(UsageMaxPages, true)}
	got, err := fetchSecurityUsage(context.Background(), f, "2026-12-01", "2026-12-02", nil)
	require.NoError(t, err)
	require.Len(t, got, UsageMaxPages, "an answer of exactly the cap is complete")

	f = &fakeCE{pages: usagePages(UsageMaxPages+1, true)}
	got, err = fetchSecurityUsage(context.Background(), f, "2026-12-01", "2026-12-02", nil)
	require.ErrorIs(t, err, ErrUsagePageCap)
	require.Nil(t, got)
	require.Len(t, f.got, UsageMaxPages, "no request past the cap")
}

type failingCE struct{ err error }

func (f failingCE) GetCostAndUsage(context.Context, *costexplorer.GetCostAndUsageInput, ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	return nil, f.err
}

func TestFetchSecurityUsage_APIErrorIsWrapped(t *testing.T) {
	cause := errors.New("AccessDeniedException")
	_, err := fetchSecurityUsage(context.Background(), failingCE{err: cause}, "2026-12-01", "2026-12-02", nil)
	require.ErrorIs(t, err, cause)
}
