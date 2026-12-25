package asset

import (
	"context"
	"net/http"
	"testing"
	"time"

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

// Past the rank window the risk order fell back to id order, so scored and
// unscored images alternated (14, 0, 14, 0). Its tail is read in stored-risk
// order and pages by offset; the findings order's tail stays newest first.
func TestList_RiskTailIsReadInStoredRiskOrder(t *testing.T) {
	lf, ranker := tailFixture()
	lf.riskDigest = "gen-1"
	h := listHandler(lf, riskStub{}, ranker)

	_, first, _ := getList(t, h, "sort=risk&limit=3")
	require.Equal(t, []string{"db", "vm", "cname"}, rowIDs(first))
	require.Equal(t, SortStoredRisk, lf.listCalls[len(lf.listCalls)-1].Sort)
	inner, ok := decodeTailCursor(RankByRisk, first.NextCursor)
	require.True(t, ok)
	require.Equal(t, storedRiskGeneration("gen-1", []string{"db", "vm"}, lf.sweep.CompletedAt)+"."+timeMark(time.Time{})+"@1", inner, "one tail row listed under gen-1 and this window: the next tail page starts after it")

	_, second, _ := getList(t, h, "sort=risk&limit=3&cursor="+first.NextCursor)
	last := lf.listCalls[len(lf.listCalls)-1]
	require.Equal(t, SortStoredRisk, last.Sort)
	require.Equal(t, "1", last.Cursor)
	require.NotNil(t, second.RankWindow, "the rank disclosure stays on the tail")

	_, _, _ = getList(t, h, "sort=findings&limit=3")
	require.Equal(t, SortLastSeen, lf.listCalls[len(lf.listCalls)-1].Sort)
}

// A sweep publishing a new risk generation between pages re-orders the tail:
// resuming the old cursor would skip or repeat rows, so it is cursor_stale.
// A cursor past the depth bound is refused, never sorted for.
func TestList_RiskTailCursorIsBoundToItsGeneration(t *testing.T) {
	lf, ranker := tailFixture()
	lf.riskDigest = "gen-1"
	h := listHandler(lf, riskStub{}, ranker)
	_, first, _ := getList(t, h, "sort=risk&limit=3")
	require.NotEmpty(t, first.NextCursor)

	lf.riskDigest = "gen-2"
	code, _, body := getList(t, h, "sort=risk&limit=3&cursor="+first.NextCursor)
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, "cursor_stale")

	deep := encodeTailCursor(RankByRisk, encodeStoredRiskCursor(storedRiskGeneration("gen-2", []string{"db", "vm"}, lf.sweep.CompletedAt)+"."+timeMark(time.Time{}), "10001"))
	code, _, body = getList(t, h, "sort=risk&limit=3&cursor="+deep)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Contains(t, body, "cursor too deep")

	// The tail excludes the ranking window, so a window that changed between
	// pages shifts the offset just as a new generation does.
	lf.riskDigest = "gen-1"
	narrower := listHandler(lf, riskStub{}, &fakeRanker{ranked: ranker.ranked[:1]})
	code, _, body = getList(t, narrower, "sort=risk&limit=3&cursor="+first.NextCursor)
	require.Equal(t, http.StatusConflict, code, body)

	// At its depth bound the tail ends: no cursor a next request would refuse.
	require.Empty(t, nextCursor(Filter{Sort: SortStoredRisk, Cursor: "9990"}, 20, Asset{}))
	require.Equal(t, "10000", nextCursor(Filter{Sort: SortStoredRisk, Cursor: "9980"}, 20, Asset{}))

	// A sweep that rewrote the assets' own scores re-orders the tail too.
	fresh := newListFake()
	fresh.assets, fresh.riskDigest = lf.assets, "gen-1"
	resweep := listHandler(fresh, riskStub{}, ranker)
	_, page, _ := getList(t, resweep, "sort=risk&limit=3")
	require.NotEmpty(t, page.NextCursor)
	fresh.sweep.CompletedAt = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	code, _, body = getList(t, resweep, "sort=risk&limit=3&cursor="+page.NextCursor)
	require.Equal(t, http.StatusConflict, code, body)
}

// fixedMarker is a score-write marker a test moves.
type fixedMarker struct{ at *time.Time }

func (m fixedMarker) ScoresWrittenAt(context.Context) (time.Time, error) { return *m.at, nil }

// CIEM rewrites the assets' own scores inside the AWS sync, not the
// correlation sweep: a sync between pages re-orders the tail, so the cursor
// cut before it reads cursor_stale.
func TestList_RiskTailCursorIsBoundToScoreWrites(t *testing.T) {
	lf, ranker := tailFixture()
	lf.riskDigest = "gen-1"
	at := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	svc := NewService(lf)
	h := NewHandler(svc, riskStub{}).WithLister(NewLister(svc, lf, riskStub{}, ranker, nil).WithScoreWriteMarker(fixedMarker{&at}))

	_, first, _ := getList(t, h, "sort=risk&limit=3")
	require.NotEmpty(t, first.NextCursor)
	code, _, body := getList(t, h, "sort=risk&limit=3&cursor="+first.NextCursor)
	require.Equal(t, http.StatusOK, code, body, "no sync between the pages: the cursor resumes")

	at = at.Add(time.Minute)
	code, _, body = getList(t, h, "sort=risk&limit=3&cursor="+first.NextCursor)
	require.Equal(t, http.StatusConflict, code, body)
	require.Contains(t, body, "cursor_stale")
}

// The ranking breaks score ties in no fixed order: the window digest is the
// same set of ids however they come back.
func TestWindowDigestIsOrderIndependent(t *testing.T) {
	require.Equal(t, windowDigest([]string{"db", "vm"}), windowDigest([]string{"vm", "db"}))
	require.NotEqual(t, windowDigest([]string{"db", "vm"}), windowDigest([]string{"db"}))
}

// Past its depth bound the risk tail says it stopped, so a client never reads
// the list as complete.
func TestNewListResponse_TailTruncatedSaysSo(t *testing.T) {
	resp := NewListResponse(Page{TailTruncated: true}, ListRequest{Rank: RankByRisk})
	require.True(t, resp.TailTruncated)
	require.Equal(t, TailTruncatedDetail, resp.TailTruncatedReason)
	require.Empty(t, resp.NextCursor)
}

// The stored-risk key select joins the published risk under its own column
// names, orders unknown last and pages by a bound offset. It keeps the page's
// key source: FINAL only for the type-pruned default page, the argMax group
// for a filter off the sort key, and the liveness gate on both.
func TestListKeys_StoredRiskTail(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Filter
		from string
	}{
		{"default page", Filter{Kind: KindResource, Type: "container_image", IDNotIn: []string{"db"}}, "FROM assets AS k FINAL LEFT JOIN"},
		{"filtered page", Filter{Kind: KindResource, Accounts: []string{"111111111111"}, IDNotIn: []string{"db"}}, ") AS k LEFT JOIN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.f.Sort, tc.f.Cursor = SortStoredRisk, "40"
			query, args, err := listKeys(tc.f, 20, false)
			require.NoError(t, err)
			require.Contains(t, query, tc.from)
			require.Contains(t, query, "AS r ON r.risk_id = k.id")
			require.Contains(t, query, "pinned=1")
			require.Contains(t, query, inventoryReadCond)
			require.Contains(t, query, "ORDER BY greatest(k.risk_score, r.stored_risk) DESC, (r.risk_id = '' AND k.risk_score = 0) ASC, k.id ASC LIMIT ? OFFSET ?")
			require.Equal(t, []any{20, 40}, args[len(args)-2:])
			if tc.name == "filtered page" {
				require.NotContains(t, query, "FINAL", "a filter off the sort key reads keys by argMax, never a filtered FINAL")
			}
			page, _, err := listQuery(tc.f)
			require.NoError(t, err)
			require.Contains(t, page, "ORDER BY greatest(a.current.11,r.risk_score) DESC,(r.id='' AND a.current.11=0) ASC,a.id ASC")
		})
	}
	_, _, err := listKeys(Filter{Sort: SortStoredRisk, Cursor: "-1"}, 20, false)
	require.ErrorIs(t, err, ErrBadCursor)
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
