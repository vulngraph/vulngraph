package asset

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// riskStub answers the per-row risk read for the tail's rows.
type riskStub struct{ risk map[string]AssetRisk }

func (r riskStub) RiskiestResources(context.Context, int) ([]RankedRisk, error) { return nil, nil }

func (r riskStub) RiskByResource(_ context.Context, ids []string) (map[string]AssetRisk, error) {
	out := map[string]AssetRisk{}
	for _, id := range ids {
		if v, ok := r.risk[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

func tailFixture() (*listFake, *fakeRanker) {
	lf := newListFake()
	for _, id := range []string{"cname", "ns", "soa", "vm", "db"} {
		lf.assets[id] = Asset{ID: id, Name: id, Type: "ec2_instance"}
	}
	ranker := &fakeRanker{ranked: []RankedRisk{
		{ResourceID: "db", AssetRisk: AssetRisk{Count: 2, MaxScore: 92}},
		{ResourceID: "vm", AssetRisk: AssetRisk{Count: 1, MaxScore: 40}},
	}}
	return lf, ranker
}

// The risk order lists the scored assets worst first and then every unscored
// one, on the same page: the default view never hides the unscored assets
// nor puts them first.
func TestList_RiskOrderListsUnscoredAssetsLast(t *testing.T) {
	lf, ranker := tailFixture()
	h := listHandler(lf, riskStub{}, ranker)

	code, page, body := getList(t, h, "sort=risk")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"db", "vm", "cname", "ns", "soa"}, rowIDs(page), "scored worst first, then the unscored")
	require.EqualValues(t, 92, page.Items[0].MaxScore)
	for _, it := range page.Items {
		require.True(t, it.RiskKnown, "%s: the tail's risk is read, not assumed", it.ID)
	}
	require.Empty(t, page.NextCursor)
}

// A ranking that fills its page is followed by the tail on the next page, and
// a tail cursor resumes only its own order.
func TestList_RiskOrderPagesIntoTheTail(t *testing.T) {
	lf, ranker := tailFixture()
	h := listHandler(lf, riskStub{}, ranker)

	_, first, _ := getList(t, h, "sort=risk&limit=2")
	require.Equal(t, []string{"db", "vm"}, rowIDs(first))
	require.NotEmpty(t, first.NextCursor)
	_, second, _ := getList(t, h, "sort=risk&limit=2&cursor="+first.NextCursor)
	require.Equal(t, []string{"cname", "ns"}, rowIDs(second), "the tail follows the ranking, never repeating a ranked row")
	code, _, _ := getList(t, h, "sort=findings&limit=2&cursor="+first.NextCursor)
	require.Equal(t, http.StatusBadRequest, code, "a risk tail cursor does not resume the findings order")
}

// A finding selection has no tail: an asset with no finding cannot be KEV.
func TestList_FindingSelectionHasNoTail(t *testing.T) {
	lf, ranker := tailFixture()
	ranker.ranked[0].HasKEV = true
	_, page, _ := getList(t, listHandler(lf, riskStub{}, ranker), "sort=risk&kev=true")
	require.Equal(t, []string{"db"}, rowIDs(page))
}

// With nothing ranked at all the risk order is the unscored assets alone.
func TestList_RiskOrderWithNothingRankedIsTheTail(t *testing.T) {
	lf, _ := tailFixture()
	_, page, _ := getList(t, listHandler(lf, riskStub{}, &fakeRanker{}), "sort=risk")
	require.Equal(t, []string{"cname", "db", "ns", "soa", "vm"}, rowIDs(page))
}

// The tail's exclusion is a bound NOT IN on the page's own filter, never a new
// id lookup: it keeps the default page's key read (no argMax switch, no
// filtered FINAL id set), and the ids are bound, not interpolated.
func TestListKeys_TailExcludesTheRankedIDs(t *testing.T) {
	query, args, err := listKeys(Filter{Kind: KindResource, IDNotIn: []string{"db", "vm"}}, 50, false)
	require.NoError(t, err)
	require.Contains(t, query, "id NOT IN (?, ?)")
	require.Contains(t, query, "FROM assets FINAL", "the default page's key read, as without the tail")
	require.Contains(t, args, "db")
	require.Contains(t, args, "vm")
}

func TestTailCursorIsOrderBound(t *testing.T) {
	inner, ok := decodeTailCursor(RankByRisk, encodeTailCursor(RankByRisk, "abc|def"))
	require.True(t, ok)
	require.Equal(t, "abc|def", inner)
	_, ok = decodeTailCursor(RankByFindings, encodeTailCursor(RankByRisk, ""))
	require.False(t, ok)
	_, ok = decodeTailCursor(RankByRisk, EncodeRankCursor(RankByRisk, 3))
	require.False(t, ok)
	_, err := DecodeRankCursor(RankByRisk, encodeTailCursor(RankByRisk, ""))
	require.ErrorIs(t, err, ErrBadCursor)
}
