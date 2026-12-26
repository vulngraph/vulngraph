package costdata

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func opp(id, typ, acct, region string, usd float64, priced bool) Opportunity {
	reason := reasonFor(typ)
	return Opportunity{AssetID: id, Type: typ, Reason: reason, Category: CategoryHygiene, AccountID: acct, Region: region, Priced: priced, MonthlyUSD: usd}
}

// reasonFor is the idle reason of a test item's type.
func reasonFor(typ string) string {
	if typ == "ebs_volume" {
		return "unattached_volume"
	}
	return "unassociated_ip"
}

func ids(items []Opportunity) []string {
	out := make([]string, len(items))
	for i, o := range items {
		out[i] = o.AssetID
	}
	return out
}

var queryItems = []Opportunity{
	opp("eip-a", "elastic_ip", "111111111111", "us-east-1", 3.65, true),
	opp("vol-b", "ebs_volume", "111111111111", "eu-west-1", 40, true),
	opp("vol-c", "ebs_volume", "222222222222", "eu-west-1", 8, true),
	opp("vol-d", "ebs_volume", "222222222222", "", 0, false),
	opp("vol-e", "ebs_volume", "", "us-east-1", 8, true),
}

func TestSelectOpportunities(t *testing.T) {
	full := OpportunityReport{Items: queryItems, MonthlyUSD: 59.65, MonthlyKnown: true}
	tests := []struct {
		name      string
		rep       OpportunityReport
		q         OpportunityQuery
		wantIDs   []string
		matched   int
		usd       float64
		known     bool
		floor     bool
		next      int
		wantGroup []OpportunityGroup
	}{
		{name: "empty report", rep: OpportunityReport{MonthlyKnown: true}, wantIDs: []string{}, known: true, next: -1},
		{
			name: "no query: every item, largest first, unpriced last, ties by id", rep: full,
			wantIDs: []string{"vol-b", "vol-c", "vol-e", "eip-a", "vol-d"}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
		},
		{
			name: "ascending keeps unpriced last", rep: full, q: OpportunityQuery{Sort: SortSavingAsc},
			wantIDs: []string{"eip-a", "vol-c", "vol-e", "vol-b", "vol-d"}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
		},
		{
			name: "account filter", rep: full, q: OpportunityQuery{AccountID: "111111111111"},
			wantIDs: []string{"vol-b", "eip-a"}, matched: 2, usd: 43.65, known: true, next: -1,
		},
		{
			name: "region and type filters combine", rep: full, q: OpportunityQuery{Region: "eu-west-1", Type: "ebs_volume"},
			wantIDs: []string{"vol-b", "vol-c"}, matched: 2, usd: 48, known: true, next: -1,
		},
		{
			name: "reason and category filters", rep: full, q: OpportunityQuery{Reason: "unassociated_ip", Category: CategoryHygiene},
			wantIDs: []string{"eip-a"}, matched: 1, usd: 3.65, known: true, next: -1,
		},
		{
			name: "a filter matching nothing is $0 when the report is complete", rep: full, q: OpportunityQuery{Region: "ap-south-1"},
			wantIDs: []string{}, known: true, next: -1,
		},
		{
			name: "a filter matching nothing is a floor when the read was truncated",
			rep:  OpportunityReport{Items: queryItems, MonthlyKnown: true, Truncated: true}, q: OpportunityQuery{Region: "ap-south-1"},
			wantIDs: []string{}, known: true, floor: true, next: -1,
		},
		{
			name: "stale resources make every match a floor",
			rep:  OpportunityReport{Items: queryItems, MonthlyKnown: true, Stale: 2}, q: OpportunityQuery{AccountID: "111111111111"},
			wantIDs: []string{"vol-b", "eip-a"}, matched: 2, usd: 43.65, known: true, floor: true, next: -1,
		},
		{
			name: "unread types make every match a floor",
			rep:  OpportunityReport{Items: queryItems, MonthlyKnown: true, Unread: []string{"elastic_ip"}}, q: OpportunityQuery{AccountID: "111111111111"},
			wantIDs: []string{"vol-b", "eip-a"}, matched: 2, usd: 43.65, known: true, floor: true, next: -1,
		},
		{
			name: "a partly priced match is a floor", rep: full, q: OpportunityQuery{AccountID: "222222222222"},
			wantIDs: []string{"vol-c", "vol-d"}, matched: 2, usd: 8, known: true, floor: true, next: -1,
		},
		{
			name:    "every match unpriced is unknown, not $0",
			rep:     OpportunityReport{Items: []Opportunity{opp("vol-d", "ebs_volume", "2", "", 0, false)}, MonthlyKnown: false},
			wantIDs: []string{"vol-d"}, matched: 1, floor: true, next: -1,
		},
		{
			name:    "report total unknown makes the match unknown",
			rep:     OpportunityReport{Items: queryItems[:1], MonthlyKnown: false, Unread: []string{"ebs_volume"}},
			wantIDs: []string{"eip-a"}, matched: 1, usd: 3.65, floor: true, next: -1,
		},
		{
			name: "first page", rep: full, q: OpportunityQuery{Limit: 2},
			wantIDs: []string{"vol-b", "vol-c"}, matched: 5, usd: 59.65, known: true, floor: true, next: 2,
		},
		{
			name: "middle page", rep: full, q: OpportunityQuery{Offset: 2, Limit: 2},
			wantIDs: []string{"vol-e", "eip-a"}, matched: 5, usd: 59.65, known: true, floor: true, next: 4,
		},
		{
			name: "last page has no next", rep: full, q: OpportunityQuery{Offset: 4, Limit: 2},
			wantIDs: []string{"vol-d"}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
		},
		{
			name: "offset past the end is an empty page with the count", rep: full, q: OpportunityQuery{Offset: 99, Limit: 2},
			wantIDs: []string{}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
		},
		{
			name: "group by account: unknown account has its own group, largest saving first", rep: full, q: OpportunityQuery{GroupBy: GroupByAccount},
			wantIDs: []string{"vol-b", "vol-c", "vol-e", "eip-a", "vol-d"}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
			wantGroup: []OpportunityGroup{
				{Key: "111111111111", Count: 2, Priced: 2, MonthlyUSD: 43.65},
				{Key: "222222222222", Count: 2, Priced: 1, NotPriced: 1, MonthlyUSD: 8, MonthlyIsFloor: true},
				{Key: "unknown", Count: 1, Priced: 1, MonthlyUSD: 8},
			},
		},
		{
			name: "groups cover the filtered set, not the page", rep: full, q: OpportunityQuery{GroupBy: GroupByRegion, Type: "ebs_volume", Limit: 1},
			wantIDs: []string{"vol-b"}, matched: 4, usd: 56, known: true, floor: true, next: 1,
			wantGroup: []OpportunityGroup{
				{Key: "eu-west-1", Count: 2, Priced: 2, MonthlyUSD: 48},
				{Key: "us-east-1", Count: 1, Priced: 1, MonthlyUSD: 8},
				{Key: "unknown", Count: 1, NotPriced: 1, MonthlyIsFloor: true},
			},
		},
		{
			name: "group by type", rep: full, q: OpportunityQuery{GroupBy: GroupByType},
			wantIDs: []string{"vol-b", "vol-c", "vol-e", "eip-a", "vol-d"}, matched: 5, usd: 59.65, known: true, floor: true, next: -1,
			wantGroup: []OpportunityGroup{
				{Key: "ebs_volume", Count: 4, Priced: 3, NotPriced: 1, MonthlyUSD: 56, MonthlyIsFloor: true},
				{Key: "elastic_ip", Count: 1, Priced: 1, MonthlyUSD: 3.65},
			},
		},
		{
			name: "group by category and reason", rep: full, q: OpportunityQuery{GroupBy: GroupByCategory, Reason: "unassociated_ip"},
			wantIDs: []string{"eip-a"}, matched: 1, usd: 3.65, known: true, next: -1,
			wantGroup: []OpportunityGroup{{Key: CategoryHygiene, Count: 1, Priced: 1, MonthlyUSD: 3.65}},
		},
		{
			name: "group by reason", rep: full, q: OpportunityQuery{GroupBy: GroupByReason, AccountID: "111111111111"},
			wantIDs: []string{"vol-b", "eip-a"}, matched: 2, usd: 43.65, known: true, next: -1,
			wantGroup: []OpportunityGroup{
				{Key: "unattached_volume", Count: 1, Priced: 1, MonthlyUSD: 40},
				{Key: "unassociated_ip", Count: 1, Priced: 1, MonthlyUSD: 3.65},
			},
		},
		{
			name: "groups are floors when the report is truncated",
			rep:  OpportunityReport{Items: queryItems[:1], MonthlyKnown: true, Truncated: true}, q: OpportunityQuery{GroupBy: GroupByType},
			wantIDs: []string{"eip-a"}, matched: 1, usd: 3.65, known: true, floor: true, next: -1,
			wantGroup: []OpportunityGroup{{Key: "elastic_ip", Count: 1, Priced: 1, MonthlyUSD: 3.65, MonthlyIsFloor: true}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := SelectOpportunities(tc.rep, tc.q)
			require.Equal(t, tc.wantIDs, ids(v.Items))
			require.Equal(t, tc.matched, v.Matched)
			require.InDelta(t, tc.usd, v.MatchedUSD, 1e-9)
			require.Equal(t, tc.known, v.MatchedKnown, "known")
			require.Equal(t, tc.floor, v.MatchedIsFloor, "floor")
			require.Equal(t, tc.next, v.NextOffset)
			require.Len(t, v.Groups, len(tc.wantGroup))
			for i, g := range tc.wantGroup {
				require.Equal(t, g.Key, v.Groups[i].Key)
				require.Equal(t, g.Count, v.Groups[i].Count, g.Key)
				require.Equal(t, g.Priced, v.Groups[i].Priced, g.Key)
				require.Equal(t, g.NotPriced, v.Groups[i].NotPriced, g.Key)
				require.InDelta(t, g.MonthlyUSD, v.Groups[i].MonthlyUSD, 1e-9, g.Key)
				require.Equal(t, g.MonthlyIsFloor, v.Groups[i].MonthlyIsFloor, g.Key)
			}
		})
	}
}

// Sorting a filtered view never reorders the report it was read from.
func TestSelectOpportunities_DoesNotMutateTheReport(t *testing.T) {
	items := append([]Opportunity{}, queryItems...)
	SelectOpportunities(OpportunityReport{Items: items}, OpportunityQuery{Sort: SortSavingAsc})
	require.Equal(t, queryItems, items)
}

func TestParseOpportunityQuery(t *testing.T) {
	tests := []struct {
		raw  string
		want OpportunityQuery
		err  bool
	}{
		{raw: "", want: OpportunityQuery{}},
		{raw: "category=hygiene&reason=unassociated_ip&account_id=111111111111&region=eu-west-1&type=elastic_ip",
			want: OpportunityQuery{Category: "hygiene", Reason: "unassociated_ip", AccountID: "111111111111", Region: "eu-west-1", Type: "elastic_ip"}},
		{raw: "sort=saving_asc&group_by=account&limit=50&cursor=100",
			want: OpportunityQuery{Sort: SortSavingAsc, GroupBy: GroupByAccount, Limit: 50, Offset: 100}},
		{raw: "limit=500", want: OpportunityQuery{Limit: 500}},
		{raw: "limit=501", err: true},
		{raw: "limit=0", err: true},
		{raw: "limit=x", err: true},
		{raw: "cursor=0", err: true},
		{raw: "cursor=-3", err: true},
		{raw: "cursor=abc", err: true},
		{raw: "sort=name", err: true},
		{raw: "group_by=owner", err: true},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			v, err := url.ParseQuery(tc.raw)
			require.NoError(t, err)
			got, err := ParseOpportunityQuery(v)
			if tc.err {
				require.True(t, errors.Is(err, ErrInvalidQuery), "%v", err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// The REST read pages, groups and totals the filtered set, and a bad query is
// a 400, never an unfiltered list.
func TestOpportunitiesHandler_FiltersGroupsAndPages(t *testing.T) {
	svc := NewService(&fakeRepo{}).WithIdleSource(fakeIdle{})
	rec := httptest.NewRecorder()
	NewHandler(svc).OpportunitiesList(rec, httptest.NewRequest(http.MethodGet, "/api/cost/opportunities?sort=name", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rep := OpportunityReport{Items: queryItems, MonthlyUSD: 59.65, MonthlyKnown: true, MonthlyIsFloor: true, Priced: 4, NotPriced: 1}
	resp := NewOpportunitiesResponse(rep, OpportunityQuery{AccountID: "222222222222", GroupBy: GroupByRegion, Limit: 1})
	body, err := json.Marshal(resp)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	require.InDelta(t, 59.65, got["monthly_usd"], 1e-9, "the grand total ignores the filter")
	require.EqualValues(t, 2, got["items_total"])
	require.InDelta(t, 8, got["matched_monthly_usd"], 1e-9)
	require.Equal(t, true, got["matched_monthly_is_floor"], "an unpriced match makes it a floor")
	require.Equal(t, "1", got["next_cursor"])
	require.EqualValues(t, MaxSavingsPage, got["read_limit"])
	require.Equal(t, SortSavingDesc, got["sort"])
	groups := got["groups"].([]any)
	require.Len(t, groups, 2)
	unknown := groups[1].(map[string]any)
	require.Equal(t, "unknown", unknown["key"])
	require.NotContains(t, unknown, "monthly_usd", "a group with nothing priced has no figure, not $0")
	require.Equal(t, CategoryHygiene, got["items"].([]any)[0].(map[string]any)["category"])
}
