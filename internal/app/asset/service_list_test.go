package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// listFake is the list storage over fakeRepo's assets: List's filtering is
// fakeRepo's (provider, type, search, ids); the footprint and facet reads are
// canned.
type listFake struct {
	*fakeRepo
	runners    map[string][]RunnerCount
	running    map[string]ImageRuns
	workloads  map[string]RunnerCount
	names      map[string]string
	runnersErr error
	listErr    error
	listCalls  []Filter
	// ownerFacets, tagKeyFacets and ownerLikeKeys back OwnerFacets,
	// TagKeyFacets (nil: unreadable) and OwnerLikeTagKeys.
	ownerFacets   FacetLists
	tagKeyFacets  FacetLists
	ownerLikeKeys []FacetCount
	// riskDigest is the active risk generation the stored-risk tail reads.
	riskDigest string
	// tagValueKinds records the kind each TagValueFacets read asked for.
	tagValueKinds []Kind
}

func (f *listFake) ActiveFindingRiskDigest(context.Context) (string, error) { return f.riskDigest, nil }

func newListFake() *listFake {
	return &listFake{fakeRepo: newFakeRepo(), runners: map[string][]RunnerCount{}, running: map[string]ImageRuns{},
		workloads: map[string]RunnerCount{}, names: map[string]string{}}
}

func (f *listFake) List(ctx context.Context, filter Filter) ([]Asset, error) {
	f.listCalls = append(f.listCalls, filter)
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeRepo.List(ctx, filter)
}

func (f *listFake) ListScan(ctx context.Context, filter Filter, n int) ([]Asset, error) {
	filter.Limit = n
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeRepo.List(ctx, filter)
}

func (f *listFake) MatchingIDs(ctx context.Context, filter Filter, limit int) ([]string, bool, error) {
	filter.Limit = 0
	rows, err := f.fakeRepo.List(ctx, filter)
	if err != nil {
		return nil, false, err
	}
	ids := idsOf(rows)
	return ids[:min(len(ids), limit)], len(ids) > limit, nil
}

func (f *listFake) PackageRunnerCounts(_ context.Context, ids []string) (map[string][]RunnerCount, error) {
	return f.runners, f.runnersErr
}

func (f *listFake) PackageRunningImages(context.Context, []string) (map[string]ImageRuns, error) {
	return f.running, nil
}

func (f *listFake) ImageWorkloads(context.Context, []string) (map[string]RunnerCount, error) {
	return f.workloads, nil
}

func (f *listFake) AccountNames(context.Context) (map[string]string, error) { return f.names, nil }

func (f *listFake) FacetDims(context.Context) (FacetDims, error) {
	d := newFacetDims()
	d.ByKind = map[string]int{}
	perKind := map[Kind]FacetDims{}
	for _, a := range f.assets {
		d.Total++
		d.ByProvider[string(a.Provider)]++
		d.ByType[a.Type]++
		d.ByKind[string(KindOf(a.Type))]++
		d.ByAccount[a.AccountID]++
		d.ByRegion[a.Region]++
		k, ok := perKind[KindOf(a.Type)]
		if !ok {
			k = newFacetDims()
			perKind[KindOf(a.Type)] = k
		}
		k.ByProvider[string(a.Provider)]++
		k.ByAccount[a.AccountID]++
		k.ByRegion[a.Region]++
	}
	d.Kinds = splitByKind(d, perKind)
	return d, nil
}

func (f *listFake) TagKeyFacets(context.Context) (FacetLists, error) {
	if f.tagKeyFacets != nil {
		return f.tagKeyFacets, nil
	}
	return nil, errors.New("tag keys unreadable")
}

func (f *listFake) TagValueFacets(_ context.Context, _ string, kind Kind) ([]FacetCount, bool, error) {
	f.tagValueKinds = append(f.tagValueKinds, kind)
	return []FacetCount{{Value: "payments", Count: 2}}, false, nil
}

func (f *listFake) OwnerFacets(context.Context, []string) (FacetLists, error) {
	if f.ownerFacets != nil {
		return f.ownerFacets, nil
	}
	return FacetLists{"": {Items: []FacetCount{{Value: "payments", Count: 2}}}}, nil
}

func (f *listFake) OwnerLikeTagKeys(context.Context) ([]FacetCount, bool, error) {
	return f.ownerLikeKeys, false, nil
}

// fakeRanker ranks by the given order; selections filter on its signals.
type fakeRanker struct {
	ranked []RankedRisk
	top    map[string]TopFinding
	err    error
	limit  int
	sel    RiskSelect
	scope  RankScope
	by     RankedSort
	// types is each ranked resource's asset type, which a scope selects on.
	types map[string]string
}

func (r *fakeRanker) RankResources(_ context.Context, sel RiskSelect, scope RankScope, by RankedSort, limit int) ([]RankedRisk, error) {
	r.limit, r.sel, r.scope, r.by = limit, sel, scope, by
	if r.err != nil {
		return nil, r.err
	}
	in, notIn := scope.TypesFor(sel) // as the finding-store adapter scopes it
	var out []RankedRisk
	for _, rr := range r.ranked {
		if (sel.KEV && !rr.HasKEV) || (sel.MustFix && !rr.MustFix) || rr.MaxScore < sel.MinScore ||
			(sel.Band != "" && rr.Band != sel.Band) {
			continue
		}
		if typ, ok := r.types[rr.ResourceID]; ok && ((len(in) > 0 && !slices.Contains(in, typ)) || slices.Contains(notIn, typ)) {
			continue
		}
		out = append(out, rr)
	}
	if by == RankByFindings {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	}
	return out[:min(limit, len(out))], nil
}

func (r *fakeRanker) TopFindings(context.Context, []string) (map[string]TopFinding, error) {
	return r.top, r.err
}

func listHandler(lf *listFake, risk RiskProvider, ranker RiskRanker) *Handler {
	svc := NewService(lf)
	return NewHandler(svc, risk).WithLister(NewLister(svc, lf, risk, ranker, nil))
}

func getList(t *testing.T, h *Handler, query string) (int, AssetListResponse, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/assets?"+query, nil))
	var page AssetListResponse
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	}
	return rec.Code, page, rec.Body.String()
}

func rowIDs(page AssetListResponse) []string {
	ids := []string{}
	for _, it := range page.Items {
		ids = append(ids, it.ID)
	}
	return ids
}

// The risk order is the finding store's ranking narrowed by every inventory
// filter, so a provider chip applies in Riskiest too, and a ranked resource
// with no live inventory row is dropped.
func TestList_RiskOrderAppliesInventoryFilters(t *testing.T) {
	lf := newListFake()
	lf.assets["pkg"] = Asset{ID: "pkg", Name: "brotli", Type: "package"}
	lf.assets["lb"] = Asset{ID: "lb", Name: "lb", Type: "load_balancer", Provider: ProviderAWS}
	lf.assets["vm"] = Asset{ID: "vm", Name: "vm", Type: "gce_instance", Provider: ProviderGCP}
	ranker := &fakeRanker{ranked: []RankedRisk{
		{ResourceID: "pkg", AssetRisk: AssetRisk{Count: 1, MaxScore: 97}},
		{ResourceID: "gone", AssetRisk: AssetRisk{Count: 9, MaxScore: 95}},
		{ResourceID: "vm", AssetRisk: AssetRisk{Count: 3, MaxScore: 90}},
		{ResourceID: "lb", AssetRisk: AssetRisk{Count: 40, MaxScore: 80}},
	}}
	h := listHandler(lf, nil, ranker)

	code, page, body := getList(t, h, "sort=risk")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"pkg", "vm", "lb"}, rowIDs(page), "ranked order; the row-less id is dropped")
	require.Equal(t, "risk", page.Sort)
	require.NotNil(t, page.RankWindow)
	require.True(t, page.Items[0].RiskKnown)
	require.EqualValues(t, 97, page.Items[0].MaxScore)

	_, page, _ = getList(t, h, "sort=risk&provider=aws")
	require.Equal(t, []string{"lb"}, rowIDs(page), "the provider filter applies to the risk order")

	_, page, _ = getList(t, h, "sort=findings")
	require.Equal(t, []string{"lb", "vm", "pkg"}, rowIDs(page), "most findings first")
	require.Equal(t, RankByFindings, ranker.by)
	require.Equal(t, rankWindow+1, ranker.limit, "the ranking reads one past its window to know it was cut")
}

// A ranked order pages by offset; its cursor is refused by another order.
func TestList_RiskOrderPages(t *testing.T) {
	lf := newListFake()
	ranker := &fakeRanker{}
	for i := range 5 {
		id := "a" + strconv.Itoa(i)
		lf.assets[id] = Asset{ID: id, Name: id, Type: "ec2_instance"}
		ranker.ranked = append(ranker.ranked, RankedRisk{ResourceID: id, AssetRisk: AssetRisk{Count: 1, MaxScore: uint8(90 - i)}})
	}
	h := listHandler(lf, nil, ranker)
	_, first, _ := getList(t, h, "sort=risk&limit=2")
	require.Equal(t, []string{"a0", "a1"}, rowIDs(first))
	require.NotEmpty(t, first.NextCursor)
	_, second, _ := getList(t, h, "sort=risk&limit=2&cursor="+first.NextCursor)
	require.Equal(t, []string{"a2", "a3"}, rowIDs(second))
	code, _, _ := getList(t, h, "sort=findings&limit=2&cursor="+first.NextCursor)
	require.Equal(t, http.StatusBadRequest, code, "a risk cursor does not resume the findings order")
}

// A cursor resumes only the order it was cut in.
func TestCursorsAreOrderBound(t *testing.T) {
	a := Asset{ID: "id|with|bars", Name: "name|with|bars", LastSeen: time.Unix(1_700_000_000, 5).UTC()}
	name, id, err := decodeNameCursor(EncodeNameCursor(a))
	require.NoError(t, err)
	require.Equal(t, a.Name, name)
	require.Equal(t, a.ID, id)
	_, _, err = decodeNameCursor(EncodeCursor(a))
	require.ErrorIs(t, err, ErrBadCursor)
	_, _, err = decodeCursor(EncodeNameCursor(a))
	require.ErrorIs(t, err, ErrBadCursor)
	_, _, err = decodeNameCursor(EncodeRankCursor(RankByRisk, 3))
	require.ErrorIs(t, err, ErrBadCursor)
	n, err := DecodeRankCursor(RankByRisk, EncodeRankCursor(RankByRisk, 3))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	_, err = DecodeRankCursor(RankByFindings, EncodeRankCursor(RankByRisk, 3))
	require.ErrorIs(t, err, ErrBadCursor)
	_, err = DecodeRankCursor(RankByRisk, EncodeCursor(a))
	require.ErrorIs(t, err, ErrBadCursor)
}

// A ranking serves the pages after the one that read it: paging does not
// recompute it, and it is read again once it is stale.
func TestList_RankingIsCachedBriefly(t *testing.T) {
	lf := newListFake()
	lf.assets["a"] = Asset{ID: "a", Name: "a", Type: "ec2_instance"}
	calls := 0
	ranker := &countingRanker{fakeRanker: fakeRanker{ranked: []RankedRisk{{ResourceID: "a", AssetRisk: AssetRisk{Count: 1, MaxScore: 50}}}}, calls: &calls}
	svc := NewService(lf)
	now := time.Unix(1_700_000_000, 0)
	svc.now = func() time.Time { return now }
	h := NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, ranker, nil))
	getList(t, h, "sort=risk")
	getList(t, h, "sort=risk")
	require.Equal(t, 1, calls)
	getList(t, h, "sort=findings")
	require.Equal(t, 2, calls, "another order is another ranking")
	now = now.Add(rankCacheTTL)
	getList(t, h, "sort=risk")
	require.Equal(t, 3, calls, "a stale ranking is read again")
}

// batchEdgeErrRepo fails the batched edge read the list's exposure claims use.
type batchEdgeErrRepo struct{ *fakeRepo }

func (batchEdgeErrRepo) EdgesOutBatch(context.Context, []string, string) ([]Edge, error) {
	return nil, errors.New("ch down")
}

type countingRanker struct {
	fakeRanker
	calls *int
}

func (r *countingRanker) RankResources(ctx context.Context, sel RiskSelect, scope RankScope, by RankedSort, limit int) ([]RankedRisk, error) {
	*r.calls++
	return r.fakeRanker.RankResources(ctx, sel, scope, by, limit)
}

// A DynamoDB view's Riskiest order listed an unscored table above three scored
// ones, because the ranking was the estate-wide window of every kind and held
// none of them. The ranking is read within the view's type, else its kind, so
// every scored asset of the scope comes before the unscored ones.
func TestList_RiskOrderRanksWithinTheKindOrType(t *testing.T) {
	lf := newListFake()
	ranker := &fakeRanker{types: map[string]string{}}
	// The estate-wide window is full of packages before any table.
	for i := range rankWindow + 5 {
		id := "pkg" + strconv.Itoa(i)
		lf.assets[id] = Asset{ID: id, Name: id, Type: "package"}
		ranker.types[id] = "package"
		ranker.ranked = append(ranker.ranked, RankedRisk{ResourceID: id, AssetRisk: AssetRisk{Count: 1, MaxScore: 90}})
	}
	for _, id := range []string{"t1", "t2", "t3"} {
		lf.assets[id] = Asset{ID: id, Name: id, Type: "dynamodb_table"}
		ranker.types[id] = "dynamodb_table"
		ranker.ranked = append(ranker.ranked, RankedRisk{ResourceID: id, AssetRisk: AssetRisk{Count: 1, MaxScore: 10}})
	}
	// t4's only finding is not scored yet: ranked, but its risk unmeasured.
	lf.assets["t4"] = Asset{ID: "t4", Name: "t4", Type: "dynamodb_table"}
	ranker.types["t4"] = "dynamodb_table"
	ranker.ranked = append(ranker.ranked, RankedRisk{ResourceID: "t4", AssetRisk: AssetRisk{Count: 1, Unscored: 1}})
	lf.assets["unscored"] = Asset{ID: "unscored", Name: "unscored", Type: "dynamodb_table", LastSeen: time.Now()}
	h := listHandler(lf, nil, ranker)

	code, page, body := getList(t, h, "sort=risk&kind=resource&type=dynamodb_table")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"t1", "t2", "t3", "t4", "unscored"}, rowIDs(page), "every scored table before the unscored one")
	require.True(t, page.Items[0].RiskKnown)
	require.False(t, page.Items[3].RiskKnown, "a ranked row whose findings are all unscored is unmeasured, not risk 0")
	require.Equal(t, UnscoredRiskReason, page.Items[3].RiskUnknownReason)
	require.Equal(t, RankScope{Type: "dynamodb_table"}, ranker.scope)

	getList(t, h, "sort=risk&kind=identity")
	require.Equal(t, RankScope{Kind: KindIdentity}, ranker.scope)
	in, notIn := RankScope{Kind: KindResource}.Types()
	require.Empty(t, in)
	require.Contains(t, notIn, "package", "the resource kind is every type the other kinds do not list, as kindCond selects it")
	in, notIn = RankScope{}.Types()
	require.Empty(t, in)
	require.Empty(t, notIn, "no kind or type ranks the whole estate")
}

// An image's own worst finding (20, monitor) is not its band: its package
// findings may sit far above it. risk_band never places an image, so the
// monitor filter does not return an image whose packages are pipeline.
func TestList_RiskBandNeverPlacesAnImage(t *testing.T) {
	lf := newListFake()
	ranker := &fakeRanker{types: map[string]string{"img": "container_image", "vol": "ebs_volume"}}
	lf.assets["img"] = Asset{ID: "img", Name: "img", Type: "container_image"}
	lf.assets["vol"] = Asset{ID: "vol", Name: "vol", Type: "ebs_volume"}
	ranker.ranked = []RankedRisk{
		{ResourceID: "img", AssetRisk: AssetRisk{Count: 3, MaxScore: 20, Band: "monitor"}},
		{ResourceID: "vol", AssetRisk: AssetRisk{Count: 1, MaxScore: 20, Band: "monitor"}},
	}
	h := listHandler(lf, nil, ranker)

	code, page, body := getList(t, h, "risk_band=monitor")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []string{"vol"}, rowIDs(page))
	code, page, body = getList(t, h, "risk_band=monitor&type=container_image")
	require.Equal(t, http.StatusOK, code, body)
	require.Empty(t, rowIDs(page), "scoped to images, the band selects none")

	in, notIn := RankScope{Type: "container_image"}.TypesFor(RiskSelect{KEV: true})
	require.Equal(t, []string{"container_image"}, in)
	require.Empty(t, notIn, "kev only misses an image, never misplaces it")
	_, notIn = RankScope{}.TypesFor(RiskSelect{Band: "monitor"})
	require.Equal(t, PackageRiskTypes, notIn)
}

// An account-limited caller is never told the size of the estate-wide
// ranking or whether it was cut: it is always told the ranking may be cut.
func TestList_ScopedCallerLearnsNothingFromTheRanking(t *testing.T) {
	lf := newListFake()
	lf.assets["a"] = Asset{ID: "a", Name: "a", Type: "ec2_instance", AccountID: "111"}
	ranker := &fakeRanker{ranked: []RankedRisk{{ResourceID: "a", AssetRisk: AssetRisk{MaxScore: 50}, HasKEV: true}}}
	svc := NewService(lf)
	l := NewLister(svc, lf, nil, ranker, nil)
	for _, req := range []ListRequest{
		{Filter: Filter{AccountIn: []string{"111"}}, Rank: RankByRisk},
		{Filter: Filter{AccountIn: []string{"111"}}, Risk: RiskSelect{KEV: true}},
	} {
		page, err := l.Page(context.Background(), req)
		require.NoError(t, err)
		require.True(t, page.RankTruncated)
		require.Zero(t, page.RankWindow)
	}
	page, err := l.Page(context.Background(), ListRequest{Rank: RankByRisk})
	require.NoError(t, err)
	require.False(t, page.RankTruncated, "an unscoped caller is told the truth")
	require.Equal(t, 1, page.RankWindow)
}

// The list row and the asset page read one exposure source: for every edge
// grade, a row's claim is the asset read's tier whenever that tier is a claim,
// so the list cannot say "possible" where the page says confirmed (or the
// reverse).
func TestList_ExposureMatchesTheAssetRead(t *testing.T) {
	for _, grade := range []string{PublicAccessConfirmed, PublicAccessPossible, "", "garbage"} {
		repo := newFakeRepo()
		repo.assets["web"] = Asset{ID: "web", Name: "web", Type: "ec2_instance"}
		props := map[string]string{}
		if grade != "" {
			props[EdgePropPublicAccess] = grade
		}
		repo.edges["web"] = []Edge{{SrcID: "web", EdgeType: "exposed_to_internet", DstID: "internet", Properties: props}}
		_, page, body := getList(t, listHandler(&listFake{fakeRepo: repo}, nil, nil), "")
		require.Len(t, page.Items, 1, body)
		require.Equal(t, exposureTierOf(t, repo, "web"), page.Items[0].ExposureTier, "grade %q", grade)
		require.True(t, page.Items[0].ExposureKnown)
	}
}

// A failed exposure read is unknown on every row, never "no claim".
func TestList_ExposureUnreadIsUnknown(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["lb"] = Asset{ID: "lb", Name: "lb", Type: "load_balancer"}
	lf := &listFake{fakeRepo: repo}
	_, page, _ := getList(t, listHandler(lf, nil, nil), "")
	require.True(t, page.Items[0].ExposureKnown)
	svc := NewService(batchEdgeErrRepo{repo})
	h := NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, nil, nil))
	_, page, _ = getList(t, h, "")
	require.False(t, page.Items[0].ExposureKnown)
	require.Empty(t, page.Items[0].ExposureTier)
}

// Without the finding store a ranked order or finding filter is unavailable,
// never an unranked page.
func TestList_RankedWithoutFindingStoreIsUnavailable(t *testing.T) {
	h := listHandler(newListFake(), nil, nil)
	for _, q := range []string{"sort=risk", "sort=findings", "kev=true", "min_risk=50", "risk_band=high", "must_fix=true"} {
		code, _, _ := getList(t, h, q)
		require.Equal(t, http.StatusServiceUnavailable, code, q)
	}
}

// min_risk, kev, must_fix and risk_band select through the ranking and apply
// in the default order too; more matches than the list can bind is a 422.
func TestList_FindingFilters(t *testing.T) {
	lf := newListFake()
	lf.assets["kev"] = Asset{ID: "kev", Name: "kev", Type: "ec2_instance"}
	lf.assets["mid"] = Asset{ID: "mid", Name: "mid", Type: "ec2_instance"}
	lf.assets["clean"] = Asset{ID: "clean", Name: "clean", Type: "ec2_instance"}
	ranker := &fakeRanker{ranked: []RankedRisk{
		{ResourceID: "kev", AssetRisk: AssetRisk{Count: 1, MaxScore: 88, Band: "page"}, HasKEV: true},
		{ResourceID: "mid", AssetRisk: AssetRisk{Count: 2, MaxScore: 60, Band: "pipeline"}, MustFix: true},
	}}
	h := listHandler(lf, nil, ranker)
	for q, want := range map[string][]string{
		"min_risk=85":        {"kev"},
		"min_risk=50":        {"kev", "mid"},
		"min_risk=95":        {},
		"kev=true":           {"kev"},
		"must_fix=true":      {"mid"},
		"risk_band=pipeline": {"mid"},
	} {
		code, page, body := getList(t, h, q)
		require.Equal(t, http.StatusOK, code, body)
		require.ElementsMatch(t, want, rowIDs(page), q)
	}
	code, _, _ := getList(t, h, "min_risk=50&min_score=50")
	require.Equal(t, http.StatusBadRequest, code, "two different scores")

	// More matches than the window is the first rankWindow, said to be cut,
	// never a refusal and never a silently short list.
	many := &fakeRanker{}
	for i := 0; i <= rankWindow; i++ {
		id := strconv.Itoa(i)
		many.ranked = append(many.ranked, RankedRisk{ResourceID: id, AssetRisk: AssetRisk{MaxScore: 90}, HasKEV: true})
	}
	lf.assets["0"] = Asset{ID: "0", Name: "first", Type: "ec2_instance"}
	lf.assets[strconv.Itoa(rankWindow)] = Asset{ID: strconv.Itoa(rankWindow), Name: "cut", Type: "ec2_instance"}
	code, page, body := getList(t, listHandler(lf, nil, many), "kev=true")
	require.Equal(t, http.StatusOK, code, body)
	require.True(t, page.RankTruncated)
	require.Equal(t, rankWindow, *page.RankWindow)
	require.Equal(t, []string{"0"}, rowIDs(page), "the resource past the window is not listed")

	code, _, _ = getList(t, listHandler(lf, nil, &fakeRanker{err: errors.New("ch down")}), "min_risk=50")
	require.Equal(t, http.StatusInternalServerError, code, "an unread ranking is an error, never an unfiltered page")
}

// Each row explains itself: the worst finding, the owner, the exposure claim,
// the account's name, the kind, and what the search matched.
func TestList_RowsExplainThemselves(t *testing.T) {
	lf := newListFake()
	lf.assets["i-0abc"] = Asset{ID: "i-0abc", Name: "web", Type: "ec2_instance", Provider: ProviderAWS,
		AccountID: "111", PrivateIP: "10.1.2.3", Tags: map[string]string{"team": "Payments", "env": "prod"}}
	lf.names["111"] = "payments-prod"
	lf.edges["i-0abc"] = []Edge{{SrcID: "i-0abc", EdgeType: "exposed_to_internet", DstID: "internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessPossible}}}
	risk := stubRisk{byID: map[string]AssetRisk{"i-0abc": {Count: 12, MaxScore: 91, Band: "critical"}}}
	ranker := &fakeRanker{top: map[string]TopFinding{"i-0abc": {
		FindingID: "f1", Title: "OpenSSL buffer overflow", CheckID: "CVE-2025-0001", Score: 91, KEV: true,
		MustFixClass: "must_fix", MustFixReason: "internet-reachable · KEV · blast 12", Issues: 10,
	}}}
	code, page, body := getList(t, listHandler(lf, risk, ranker), "q=10.1.0.0/16")
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, page.Items, 1)
	row := page.Items[0]
	require.Equal(t, KindResource, row.Kind)
	require.Equal(t, "payments-prod", row.AccountName)
	require.Equal(t, PublicAccessPossible, row.ExposureTier)
	require.True(t, row.WhyKnown)
	require.Equal(t, "CVE-2025-0001", row.Why.CheckID)
	require.True(t, row.Why.KEV)
	require.Equal(t, 10, row.Why.Issues)
	require.True(t, row.OwnerKnown)
	require.Equal(t, "payments", row.Owner.Team)
	require.Equal(t, OwnerSourceTag, row.Owner.Source)
	require.Equal(t, EnvProd, row.Environment)
	require.Equal(t, "matched private IP 10.1.2.3 in 10.1.0.0/16", row.MatchedOn)
	require.Nil(t, row.Footprint, "an instance has no footprint")
}

// A package's row says where it is installed and whether it runs, and an
// unread footprint is unknown, never "installed nowhere".
func TestList_PackageFootprint(t *testing.T) {
	lf := newListFake()
	lf.assets["pkg:deb/debian/curl@8"] = Asset{ID: "pkg:deb/debian/curl@8", Name: "curl", Type: "package"}
	lf.assets["image/sha256:aa"] = Asset{ID: "image/sha256:aa", Name: "registry.example/app:v1", Type: "container_image"}
	lf.assets["vm-1"] = Asset{ID: "vm-1", Name: "build-host", Type: "ec2_instance"}
	lf.runners["pkg:deb/debian/curl@8"] = []RunnerCount{
		{Type: "container_image", Count: 4, Sample: []string{"image/sha256:aa"}},
		{Type: "ec2_instance", Count: 2, Sample: []string{"vm-1"}},
		{Type: "github_repo", Count: 1, Sample: []string{"org/repo"}},
	}
	lf.running["pkg:deb/debian/curl@8"] = ImageRuns{Running: 1}
	h := listHandler(lf, nil, nil)
	code, page, body := getList(t, h, "type=package")
	require.Equal(t, http.StatusOK, code, body)
	fp := page.Items[0].Footprint
	require.NotNil(t, fp)
	require.True(t, fp.Known)
	require.Equal(t, 4, fp.Images)
	require.Equal(t, 2, fp.Hosts)
	require.Equal(t, 1, fp.Repos)
	require.Equal(t, "yes", fp.Running)
	require.Equal(t, LocationResponse{ID: "image/sha256:aa", Name: "registry.example/app:v1", Type: "container_image"}, fp.Top[0])
	require.Equal(t, LocationResponse{ID: "vm-1", Name: "build-host", Type: "ec2_instance"}, fp.Top[1])
	require.Equal(t, LocationResponse{ID: "org/repo", Type: "github_repo"}, fp.Top[2], "an unread location keeps its id")

	lf.runnersErr = errors.New("ch down")
	_, page, _ = getList(t, h, "type=package")
	fp = page.Items[0].Footprint
	require.False(t, fp.Known)
	require.Equal(t, "unknown", fp.Running)
	require.NotEmpty(t, fp.UnknownReason)
}

// running=no is a measurement only with a complete workload inventory; with
// a gap it is refused, saying the gap.
func TestList_RunningNoNeedsACompleteInventory(t *testing.T) {
	lf := newListFake()
	code, _, body := getList(t, listHandler(lf, nil, nil), "running=no")
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, "no workload inventory source exists")
}

// Binary packages of one source package and version are one row, with their
// findings deduplicated by CVE.
func TestList_GroupsBinaryPackagesBySource(t *testing.T) {
	lf := newListFake()
	meta := func(name string) map[string]string {
		return map[string]string{"ecosystem": "Debian:13", "package": name, "version": "3.5.6-1~deb13u1", "source_package": "openssl"}
	}
	for _, name := range []string{"openssl", "libssl3t64", "openssl-provider-legacy"} {
		id := "pkg:deb/debian/" + name + "@3.5.6-1~deb13u1"
		lf.assets[id] = Asset{ID: id, Name: name, Type: "package", Metadata: meta(name)}
	}
	lf.assets["pkg:npm/left-pad@1"] = Asset{ID: "pkg:npm/left-pad@1", Name: "left-pad", Type: "package",
		Metadata: map[string]string{"ecosystem": "npm", "version": "1"}}
	top := map[string]TopFinding{}
	for id := range lf.assets {
		top[id] = TopFinding{Title: "t", IssueKeys: []string{"CVE-1", "CVE-2"}, Issues: 2}
	}
	top["pkg:deb/debian/openssl@3.5.6-1~deb13u1"] = TopFinding{IssueKeys: []string{"CVE-1", "CVE-3"}, Issues: 2}
	risk := stubRisk{byID: map[string]AssetRisk{}}
	code, page, body := getList(t, listHandler(lf, risk, &fakeRanker{top: top}), "type=package")
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, page.Items, 2, "three openssl binaries are one row beside left-pad")
	var group *AssetRowResponse
	for i := range page.Items {
		if page.Items[i].Group != nil {
			group = &page.Items[i]
		}
	}
	require.NotNil(t, group)
	require.Equal(t, "openssl 3.5.6-1~deb13u1", group.Group.Label)
	require.Len(t, group.Group.Packages, 3)
	require.Len(t, group.Members, 2)
	require.True(t, group.Group.IssuesKnown)
	require.Equal(t, 3, group.Group.Issues, "CVE-1, CVE-2 and CVE-3, each once")
}

// An environment filter is the Go classifier over a bounded scan.
func TestList_EnvironmentFilter(t *testing.T) {
	lf := newListFake()
	lf.assets["p"] = Asset{ID: "p", Name: "p", Type: "ec2_instance", Tags: map[string]string{"env": "production"}}
	lf.assets["d"] = Asset{ID: "d", Name: "d", Type: "ec2_instance", Tags: map[string]string{"stage": "dev"}}
	lf.assets["u"] = Asset{ID: "u", Name: "u", Type: "ec2_instance"}
	h := listHandler(lf, nil, nil)
	for q, want := range map[string][]string{
		"environment=prod":    {"p"},
		"environment=dev":     {"d"},
		"environment=unknown": {"u"},
	} {
		code, page, body := getList(t, h, q)
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, want, rowIDs(page), q)
		require.Empty(t, page.NextCursor, "the scan read every row")
	}
}

// The filter facets say which counts are unknown rather than zero, and an
// unread list facet is known false.
func TestFacets(t *testing.T) {
	lf := newListFake()
	lf.assets["a"] = Asset{ID: "a", Type: "package"}
	lf.assets["b"] = Asset{ID: "b", Type: "ec2_instance", Provider: ProviderAWS, AccountID: "111"}
	lf.names["111"] = "payments-prod"
	rec := httptest.NewRecorder()
	listHandler(lf, nil, nil).Facets(rec, httptest.NewRequest(http.MethodGet, "/api/assets/facets", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got FacetsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, 2, got.Total)
	require.Equal(t, map[string]int{"aws": 1, ProviderUnattributed: 1}, got.ByProvider)
	require.Len(t, got.Kinds, len(Kinds))
	require.Equal(t, KindResource, got.Kinds[0].ID)
	require.Equal(t, 1, got.Kinds[0].Count)
	require.NotEmpty(t, got.Kinds[0].Definition)
	require.Equal(t, []accountFacet{{ID: "111", Name: "payments-prod", Count: 1}}, got.Accounts)
	require.False(t, got.TagKeys.Known, "an unread tag-key list is unknown, not empty")
	require.True(t, got.Owners.Known)
	require.Contains(t, got.Unknown, "environment")
}

// Inside the Cloud & infrastructure tab an account read more assets than the
// whole tab held, and GitHub's code assets were offered as a provider: the
// counts were estate-wide. ?kind= scopes every count and list to the kind;
// the tabs' own counts stay estate-wide, and a bad kind is refused.
// The tag filter's value counts sit beside the kind tab's other counts, so
// they are the tab's own: ?kind= reaches the read, and a bad kind is a 400.
func TestTagValues_ScopedToKind(t *testing.T) {
	lf := newListFake()
	get := func(query string) int {
		rec := httptest.NewRecorder()
		listHandler(lf, nil, nil).TagValues(rec, httptest.NewRequest(http.MethodGet, "/api/assets/tag-values?key=team"+query, nil))
		return rec.Code
	}
	require.Equal(t, http.StatusOK, get("&kind=resource"))
	require.Equal(t, http.StatusOK, get(""))
	require.Equal(t, http.StatusBadRequest, get("&kind=planet"))
	require.Equal(t, []Kind{KindResource, ""}, lf.tagValueKinds)
	require.Contains(t, assetTagValueFacets, "(? = '' OR "+kindExpr+" = ?)")
}

func TestFacets_ScopedToKind(t *testing.T) {
	lf := newListFake()
	lf.assets["img"] = Asset{ID: "img", Type: "container_image", AccountID: "111"}
	lf.assets["repo"] = Asset{ID: "repo", Type: "github_repo", Provider: ProviderGitHub}
	lf.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance", Provider: ProviderAWS, AccountID: "111", Region: "eu-west-1"}
	lf.tagKeyFacets = FacetLists{
		"":           {Items: []FacetCount{{Value: "team", Count: 3}}},
		KindResource: {Items: []FacetCount{{Value: "team", Count: 1}}},
	}
	lf.ownerFacets = FacetLists{
		"":           {Items: []FacetCount{{Value: "payments", Count: 3}}, Truncated: true},
		KindResource: {Items: []FacetCount{{Value: "payments", Count: 1}}},
	}
	get := func(query string) (int, FacetsResponse) {
		rec := httptest.NewRecorder()
		listHandler(lf, nil, nil).Facets(rec, httptest.NewRequest(http.MethodGet, "/api/assets/facets"+query, nil))
		var got FacetsResponse
		if rec.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		}
		return rec.Code, got
	}

	code, got := get("?kind=resource")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, KindResource, got.Kind)
	require.Equal(t, 1, got.Total)
	require.Equal(t, map[string]int{"aws": 1}, got.ByProvider, "the code tab's GitHub assets are not offered on the cloud tab")
	require.Equal(t, map[string]int{"ec2_instance": 1}, got.ByType)
	require.Equal(t, map[string]int{"eu-west-1": 1}, got.ByRegion)
	require.Equal(t, []accountFacet{{ID: "111", Count: 1}}, got.Accounts, "the image in the same account is the software tab's")
	require.Equal(t, []facetValue{{Value: "team", Count: 1}}, got.TagKeys.Items)
	require.Equal(t, []facetValue{{Value: "payments", Count: 1}}, got.Owners.Items)
	require.False(t, got.Owners.Truncated)
	counts := map[Kind]int{}
	for _, k := range got.Kinds {
		counts[k.ID] = k.Count
	}
	require.Equal(t, map[Kind]int{KindResource: 1, KindCode: 1, KindSoftware: 1, KindIdentity: 0}, counts, "the tabs stay estate-wide")

	_, all := get("")
	require.Equal(t, Kind(""), all.Kind)
	require.Equal(t, 3, all.Total)
	require.Equal(t, []accountFacet{{ID: "111", Count: 2}}, all.Accounts)
	require.True(t, all.Owners.Truncated)

	code, _ = get("?kind=planet")
	require.Equal(t, http.StatusBadRequest, code)
}

// A list without its reader wired is 503, after the query is validated.
func TestList_NotWiredIsUnavailable(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(nil, nil).List(rec, httptest.NewRequest(http.MethodGet, "/api/assets", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}
