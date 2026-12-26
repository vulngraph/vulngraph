package costdata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeIdle struct {
	report asset.IdleReport
	err    error
}

func (f fakeIdle) IdleResources(context.Context) (asset.IdleReport, error) { return f.report, f.err }

var now = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func vol(id string, gb int, typ string) asset.IdleResource {
	return asset.IdleResource{ID: id, Type: "ebs_volume", Reason: asset.IdleUnattachedVolume,
		SizeGB: gb, SizeKnown: gb > 0, VolumeType: typ, LastSeen: now.Add(-time.Hour)}
}

func TestPriceOne(t *testing.T) {
	for _, tc := range []struct {
		name      string
		in        asset.IdleResource
		priced    bool
		monthly   float64
		notPriced string
	}{
		{"gp3 volume", vol("v", 100, "gp3"), true, 8, ""},
		{"gp2 volume", vol("v", 100, "gp2"), true, 10, ""},
		{"sc1 volume", vol("v", 1000, "sc1"), true, 15, ""},
		{"type not collected", vol("v", 100, ""), false, 0, "volume type was not collected"},
		{"size not collected", vol("v", 0, "gp3"), false, 0, "size was not collected"},
		{"unknown type", vol("v", 10, "gp9"), false, 0, "no list price"},
		{"idle elastic ip", asset.IdleResource{ID: "e", Type: "elastic_ip", Reason: asset.IdleUnassociatedIP}, true, 3.65, ""},
		{"unknown reason", asset.IdleResource{ID: "x", Reason: "other"}, false, 0, "no price rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := priceOne(tc.in)
			require.Equal(t, tc.priced, o.Priced)
			require.InDelta(t, tc.monthly, o.MonthlyUSD, 1e-9)
			if tc.priced {
				require.NotEmpty(t, o.PriceBasis)
				require.Empty(t, o.NotPricedReason)
			} else {
				require.Contains(t, o.NotPricedReason, tc.notPriced)
				require.Zero(t, o.MonthlyUSD, "an unpriced item carries no dollar figure")
			}
			if tc.in.Reason != "other" {
				require.NotEmpty(t, o.Action)
				require.NotEmpty(t, o.Evidence)
			}
			require.Equal(t, "unknown", o.Environment, "an unclassified environment reads unknown")
		})
	}
}

func TestPriceOpportunities_RanksAndCountsHonestly(t *testing.T) {
	rep := priceOpportunities(asset.IdleReport{Truncated: true, Stale: 1, Resources: []asset.IdleResource{
		vol("v-small", 10, "gp3"),
		vol("v-unpriced", 100, ""),
		vol("v-big", 1000, "gp2"),
		{ID: "eip", Type: "elastic_ip", Reason: asset.IdleUnassociatedIP, LastSeen: now},
	}})

	ids := make([]string, len(rep.Items))
	for i, o := range rep.Items {
		ids[i] = o.AssetID
	}
	require.Equal(t, []string{"v-big", "eip", "v-small", "v-unpriced"}, ids, "priced by dollars first, then unpriced")
	require.InDelta(t, 100+3.65+0.8, rep.MonthlyUSD, 1e-9, "unpriced items are not in the total")
	require.Equal(t, 3, rep.Priced)
	require.Equal(t, 1, rep.NotPriced)
	require.Equal(t, 1, rep.Stale, "stale resources are counted from the inventory, never priced")
	require.True(t, rep.Truncated)
	require.True(t, rep.MonthlyKnown)
	require.True(t, rep.MonthlyIsFloor)
	require.Equal(t, PricingBasis, rep.PricingBasis)

	resp := NewOpportunitiesResponse(rep, OpportunityQuery{})
	require.Equal(t, KindEstimated, resp.Kind)
	require.NotNil(t, resp.MonthlyUSD)
	require.True(t, resp.MonthlyIsFloor)
	require.Nil(t, resp.Items[3].MonthlyUSD, "unpriced: no monthly_usd on the wire")
	require.Equal(t, "/investigate/assets/v-big", resp.Items[0].AssetPath)
}

func TestPriceOpportunities_UnknownIsNotZero(t *testing.T) {
	for name, tc := range map[string]struct {
		in    asset.IdleReport
		known bool
		floor bool
	}{
		"nothing collected":      {asset.IdleReport{Unread: asset.IdleTypes}, false, true},
		"idle but none priced":   {asset.IdleReport{Resources: []asset.IdleResource{vol("v", 100, "")}}, false, true},
		"one type not collected": {asset.IdleReport{Unread: []string{"elastic_ip"}}, true, true},
		"only stale ones":        {asset.IdleReport{Stale: 3}, true, true},
		"truly nothing idle":     {asset.IdleReport{}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			rep := priceOpportunities(tc.in)
			require.Equal(t, tc.known, rep.MonthlyKnown)
			require.Equal(t, tc.floor, rep.MonthlyIsFloor)
			resp := NewOpportunitiesResponse(rep, OpportunityQuery{})
			require.Equal(t, tc.known, resp.MonthlyUSD != nil, "an unknown total is absent, never $0")
			require.NotNil(t, resp.UnreadTypes)
		})
	}
}

func TestOpportunities_ErrorsAreNotEmptyReports(t *testing.T) {
	_, err := NewService(&fakeRepo{}).Opportunities(context.Background())
	require.ErrorIs(t, err, ErrOpportunitiesUnavailable)

	boom := errors.New("clickhouse down")
	_, err = NewService(&fakeRepo{}).WithIdleSource(fakeIdle{err: boom}).Opportunities(context.Background())
	require.ErrorIs(t, err, boom)

	rec := httptest.NewRecorder()
	NewHandler(NewService(&fakeRepo{})).OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	rec = httptest.NewRecorder()
	svc := NewService(&fakeRepo{}).WithIdleSource(fakeIdle{report: asset.IdleReport{Resources: []asset.IdleResource{vol("v", 100, "gp3")}}})
	NewHandler(svc).OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"monthly_usd":8`)
	require.Contains(t, rec.Body.String(), `"kind":"estimated"`)
}
