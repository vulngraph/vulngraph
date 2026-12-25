package aws

import (
	"context"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"github.com/stretchr/testify/require"
)

type fakeCE struct {
	pages []*costexplorer.GetCostAndUsageOutput
	got   []*costexplorer.GetCostAndUsageInput
}

func (f *fakeCE) GetCostAndUsage(_ context.Context, in *costexplorer.GetCostAndUsageInput, _ ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	cp := *in
	f.got = append(f.got, &cp)
	out := f.pages[0]
	f.pages = f.pages[1:]
	return out, nil
}

func ceGroup(service, account, amount string) cetypes.Group {
	return cetypes.Group{
		Keys:    []string{service, account},
		Metrics: map[string]cetypes.MetricValue{CostMetric: {Amount: awssdk.String(amount), Unit: awssdk.String("USD")}},
	}
}

func ceDay(date string, groups ...cetypes.Group) cetypes.ResultByTime {
	return cetypes.ResultByTime{TimePeriod: &cetypes.DateInterval{Start: awssdk.String(date)}, Groups: groups}
}

// An organization's management account answers for every member: each row
// must carry its own account, or a member's spend is counted twice when its
// own connector reports it too.
func TestFetchCostByService_GroupsByLinkedAccountAcrossPages(t *testing.T) {
	f := &fakeCE{pages: []*costexplorer.GetCostAndUsageOutput{
		{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-01", ceGroup("Amazon S3", "111", "10.5"), ceGroup("Amazon S3", "222", "2"))}, NextPageToken: awssdk.String("p2")},
		{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-02", ceGroup("AWS Support", "111", "1.25"))}},
	}}
	got, err := fetchCostByService(context.Background(), f, "2026-12-01", "2026-12-03")
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, "111", got[0].AccountID)
	require.Equal(t, "222", got[1].AccountID)
	require.InDelta(t, 10.5, got[0].CostUSD, 1e-9)
	require.Equal(t, "AWS Support", got[2].Service)

	in := f.got[0]
	require.Equal(t, []string{CostMetric}, in.Metrics)
	require.Equal(t, "SERVICE", awssdk.ToString(in.GroupBy[0].Key))
	require.Equal(t, "LINKED_ACCOUNT", awssdk.ToString(in.GroupBy[1].Key))
	require.NotNil(t, in.Filter.Not, "credits, refunds and tax are excluded; everything else is kept")
	require.Equal(t, CostExcludedRecordTypes, in.Filter.Not.Dimensions.Values)
	require.Equal(t, "p2", awssdk.ToString(f.got[1].NextPageToken))
}

func TestFetchCostByService_UnattributableGroupIsAnError(t *testing.T) {
	for name, g := range map[string]cetypes.Group{
		"no account key": {Keys: []string{"Amazon S3"}, Metrics: map[string]cetypes.MetricValue{CostMetric: {Amount: awssdk.String("1")}}},
		"no metric":      {Keys: []string{"Amazon S3", "111"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeCE{pages: []*costexplorer.GetCostAndUsageOutput{{ResultsByTime: []cetypes.ResultByTime{ceDay("2026-12-01", g)}}}}
			_, err := fetchCostByService(context.Background(), f, "2026-12-01", "2026-12-02")
			require.Error(t, err)
		})
	}
}
