package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

var assetsT0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// memAssetRepo serves assets from memory with the filters, ordering and keyset
// paging of the Assets page. Only the list and summary reads are implemented.
type memAssetRepo struct {
	asset.Repo
	rows    []asset.Asset
	exposed map[string]bool
	sum     asset.Summary
	filters []asset.Filter
}

func (m *memAssetRepo) Summary(context.Context) (asset.Summary, error) { return m.sum, nil }

// EdgesOutBatch serves the REST list's exposure-claim read: no edges.
func (m *memAssetRepo) EdgesOutBatch(context.Context, []string, string) ([]asset.Edge, error) {
	return nil, nil
}

func (m *memAssetRepo) List(_ context.Context, f asset.Filter) ([]asset.Asset, error) {
	m.filters = append(m.filters, f)
	var rows []asset.Asset
	for _, a := range m.rows {
		switch {
		case f.Provider != "" && string(a.Provider) != f.Provider,
			f.Type != "" && a.Type != f.Type,
			f.Region != "" && a.Region != f.Region,
			len(f.Regions) > 0 && !contains(f.Regions, a.Region),
			f.AccountID != "" && a.AccountID != f.AccountID,
			len(f.Accounts) > 0 && !contains(f.Accounts, a.AccountID),
			f.Term.Value != "" && !strings.Contains(a.Name, f.Term.Value),
			len(f.AccountIn) > 0 && !contains(f.AccountIn, a.AccountID),
			f.Exposed && !m.exposed[a.ID],
			int(a.RiskScore) < f.MinScore,
			f.Search != "" && !strings.Contains(a.Name, f.Search):
			continue
		}
		rows = append(rows, a)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].LastSeen.Equal(rows[j].LastSeen) {
			return rows[i].LastSeen.After(rows[j].LastSeen)
		}
		return rows[i].ID < rows[j].ID
	})
	if f.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(f.Cursor)
		// asset.EncodeCursor's "<version>|<last_seen>|<id>".
		parts := strings.SplitN(string(raw), "|", 3)
		if err != nil || len(parts) != 3 {
			return nil, asset.ErrBadCursor
		}
		for i, r := range rows {
			if r.ID == parts[2] {
				rows = rows[i+1:]
				break
			}
		}
	}
	if f.Limit > 0 && len(rows) > f.Limit {
		rows = rows[:f.Limit]
	}
	return rows, nil
}

// The list reads the REST handler's lister makes beyond List: nothing on
// footprints, names or facets (the rows here are instances).
func (m *memAssetRepo) ListScan(ctx context.Context, f asset.Filter, n int) ([]asset.Asset, error) {
	f.Limit = n
	return m.List(ctx, f)
}

func (m *memAssetRepo) MatchingIDs(ctx context.Context, f asset.Filter, limit int) ([]string, bool, error) {
	rows, err := m.List(ctx, f)
	var ids []string
	for _, a := range rows {
		ids = append(ids, a.ID)
	}
	return ids, false, err
}

func (m *memAssetRepo) PackageRunnerCounts(context.Context, []string) (map[string][]asset.RunnerCount, error) {
	return nil, nil
}
func (m *memAssetRepo) PackageRunningImages(context.Context, []string) (map[string]asset.ImageRuns, error) {
	return nil, nil
}
func (m *memAssetRepo) ImageWorkloads(context.Context, []string) (map[string]asset.RunnerCount, error) {
	return nil, nil
}
func (m *memAssetRepo) AccountNames(context.Context) (map[string]string, error) { return nil, nil }
func (m *memAssetRepo) FacetDims(context.Context) (asset.FacetDims, error) {
	return asset.FacetDims{}, nil
}
func (m *memAssetRepo) TagKeyFacets(context.Context) (asset.FacetLists, error) {
	return nil, nil
}
func (m *memAssetRepo) TagValueFacets(context.Context, string, asset.Kind) ([]asset.FacetCount, bool, error) {
	return nil, false, nil
}
func (m *memAssetRepo) OwnerFacets(context.Context, []string) (asset.FacetLists, error) {
	return nil, nil
}

func (m *memAssetRepo) OwnerLikeTagKeys(context.Context) ([]asset.FacetCount, bool, error) {
	return nil, false, nil
}

func (m *memAssetRepo) ActiveFindingRiskDigest(context.Context) (string, error) { return "", nil }

// memAssetRepoSummary is a summary-only source for tests that need the tool
// registered.
type memAssetRepoSummary struct{}

func (*memAssetRepoSummary) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{}, nil
}

func testAssets() *memAssetRepo {
	row := func(id string, p asset.Provider, typ, region, account string, score uint8, age int) asset.Asset {
		return asset.Asset{
			ID: id, Name: "web-" + id, Type: typ, Provider: p, Region: region, AccountID: account,
			RiskScore: score, LastSeen: assetsT0.Add(time.Duration(age) * time.Hour), PublicIP: "203.0.113." + id,
		}
	}
	return &memAssetRepo{
		rows: []asset.Asset{
			row("1", "aws", "ec2_instance", "eu-west-1", "111", 80, 1),
			row("2", "aws", "s3_bucket", "eu-west-1", "222", 40, 2),
			row("3", "gcp", "gcs_bucket", "europe-west1", "p-1", 10, 3),
			row("4", "aws", "ec2_instance", "us-east-1", "111", 60, 4),
		},
		exposed: map[string]bool{"1": true, "3": true},
		sum: asset.Summary{
			Total: 4, ByProvider: map[string]int{"aws": 3, "gcp": 1},
			ByType: map[string]int{"ec2_instance": 2, "s3_bucket": 1, "gcs_bucket": 1},
		},
	}
}

func assetsHandler(repo asset.Repo) (*Handler, *asset.Service) {
	svc := asset.NewService(repo)
	h := NewHandler(readerOf{svc}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithAssetSummary(svc)
	return h, svc
}

// readerOf serves List from the real asset service and the rest from fakeAssets.
type readerOf struct{ svc *asset.Service }

func (r readerOf) List(ctx context.Context, f asset.Filter) ([]asset.Asset, error) {
	return r.svc.List(ctx, f)
}
func (r readerOf) GetInventory(ctx context.Context, id string) (asset.Asset, error) {
	return fakeAssets{}.GetInventory(ctx, id)
}
func (r readerOf) BlastRadius(ctx context.Context, id string, d int) (asset.BlastRadius, error) {
	return fakeAssets{}.BlastRadius(ctx, id, d)
}
func (r readerOf) FixLocation(ctx context.Context, a asset.Asset, k []string) (asset.FixLocation, error) {
	return fakeAssets{}.FixLocation(ctx, a, k)
}

type listedAssets struct {
	ids  []string
	next string
}

func callSearchAssets(t *testing.T, ctx context.Context, h *Handler, args map[string]any) listedAssets {
	t.Helper()
	if _, ok := args["query"]; !ok {
		args["query"] = "web"
	}
	out := fencedBody(t, rpcCtx(t, ctx, h, toolCall(t, "search_assets", args)))
	var got listedAssets
	for _, r := range out["assets"].([]any) {
		got.ids = append(got.ids, r.(map[string]any)["id"].(string))
	}
	require.EqualValues(t, len(got.ids), out["count"])
	got.next, _ = out["next_cursor"].(string)
	return got
}

func TestSearchAssets_Params(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	for name, tc := range map[string]struct {
		args map[string]any
		want []string
	}{
		"query only, newest first": {map[string]any{}, []string{"4", "3", "2", "1"}},
		"query narrows":            {map[string]any{"query": "web-2"}, []string{"2"}},
		"type":                     {map[string]any{"type": "ec2_instance"}, []string{"4", "1"}},
		"provider":                 {map[string]any{"provider": "gcp"}, []string{"3"}},
		"region":                   {map[string]any{"region": "eu-west-1"}, []string{"2", "1"}},
		"account_id":               {map[string]any{"account_id": "111"}, []string{"4", "1"}},
		"exposed":                  {map[string]any{"exposed": true}, []string{"3", "1"}},
		"min_score":                {map[string]any{"min_score": 60}, []string{"4", "1"}},
		"filters combine":          {map[string]any{"type": "ec2_instance", "min_score": 70}, []string{"1"}},
		"limit":                    {map[string]any{"limit": 2}, []string{"4", "3"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := callSearchAssets(t, viewerCtx(), h, tc.args)
			assert.Equal(t, tc.want, got.ids)
		})
	}
}

func TestSearchAssets_RowsCarryAccountAndNoFindingCount(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "search_assets", map[string]any{"query": "web-1"})))
	row := out["assets"].([]any)[0].(map[string]any)
	assert.Equal(t, "111", row["account_id"])
	assert.EqualValues(t, 80, row["graph_base_score"])
	assert.NotContains(t, row, "risk_score", "the severity floor must not read as the asset's risk")
	assert.NotContains(t, row, "finding_count", "the list has no finding counts, so none are promised")
	for _, tl := range h.tools {
		if tl.Name == "search_assets" {
			assert.NotContains(t, tl.Description, "finding counts and")
			assert.Contains(t, tl.Description, "no finding counts")
		}
	}
}

func TestSearchAssets_LimitBounds(t *testing.T) {
	repo := testAssets()
	h, _ := assetsHandler(repo)
	for limit, want := range map[any]int{nil: 10, 1: 1, 50: 50} {
		args := map[string]any{"query": "web"}
		if limit != nil {
			args["limit"] = limit
		}
		callSearchAssets(t, viewerCtx(), h, args)
		assert.Equal(t, want, repo.filters[len(repo.filters)-1].Limit, "limit %v", limit)
	}
}

func TestSearchAssets_InvalidParams(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	for name, args := range map[string]map[string]any{
		"query missing":      {},
		"query empty":        {"query": ""},
		"exposed string":     {"query": "web", "exposed": "yes"},
		"exposed number":     {"query": "web", "exposed": 1},
		"min_score negative": {"query": "web", "min_score": -1},
		"min_score string":   {"query": "web", "min_score": "high"},
		"limit string":       {"query": "web", "limit": "5"},
		"limit 0":            {"query": "web", "limit": 0},
		"limit negative":     {"query": "web", "limit": -3},
		"limit over the max": {"query": "web", "limit": 51},
		"exposed false":      {"query": "web", "exposed": false},
		"region number":      {"query": "web", "region": 5},
		"account_id list":    {"query": "web", "account_id": []string{"111"}},
		"cursor malformed":   {"query": "web", "cursor": "not-a-cursor"},
		"cursor number":      {"query": "web", "cursor": 4},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpc(t, h, toolCall(t, "search_assets", args))
			require.NotNil(t, resp.Error)
			assert.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}
}

func TestSearchAssets_CursorRoundTrip(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	full := callSearchAssets(t, viewerCtx(), h, map[string]any{})
	require.Len(t, full.ids, 4)
	require.Empty(t, full.next)

	var paged []string
	cursor := ""
	for pages := 0; ; pages++ {
		require.Less(t, pages, 10, "paging must end")
		args := map[string]any{"limit": 3}
		if cursor != "" {
			args["cursor"] = cursor
		}
		page := callSearchAssets(t, viewerCtx(), h, args)
		paged = append(paged, page.ids...)
		if page.next == "" {
			break
		}
		cursor = page.next
	}
	assert.Equal(t, full.ids, paged)
}

func TestSearchAssets_AccountScopedCallerSeesOnlyItsAccounts(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	assert.Equal(t, []string{"4", "1"}, callSearchAssets(t, ctx, h, map[string]any{}).ids)
	assert.Empty(t, callSearchAssets(t, ctx, h, map[string]any{"account_id": "222"}).ids, "naming another account finds nothing")
}

func TestGetAssetSummary(t *testing.T) {
	h, _ := assetsHandler(testAssets())
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_asset_summary", map[string]any{})))
	assert.EqualValues(t, 4, out["total"])
	assert.Equal(t, map[string]any{"aws": float64(3), "gcp": float64(1)}, out["by_provider"])
	assert.Equal(t, map[string]any{"ec2_instance": float64(2), "s3_bucket": float64(1), "gcs_bucket": float64(1)}, out["by_type"])
}

func restAssets(t *testing.T, repo *memAssetRepo, query string) (ids []string, next string, status int) {
	t.Helper()
	rec := httptest.NewRecorder()
	svc := asset.NewService(repo)
	asset.NewHandler(svc, nil).WithLister(asset.NewLister(svc, repo, nil, nil, nil)).
		List(rec, httptest.NewRequest(http.MethodGet, "/api/assets?"+query, nil))
	if rec.Code != http.StatusOK {
		return nil, "", rec.Code
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	for _, it := range page.Items {
		ids = append(ids, it.ID)
	}
	return ids, page.NextCursor, rec.Code
}

// The MCP tool and the REST list return the same assets, in the same order,
// with the same next cursor, for the same filters.
func TestSearchAssets_MatchesRESTList(t *testing.T) {
	repo := testAssets()
	h, _ := assetsHandler(repo)
	cursor := asset.EncodeCursor(asset.Asset{ID: "3", LastSeen: assetsT0.Add(3 * time.Hour)})
	for name, tc := range map[string]struct {
		query string
		args  map[string]any
	}{
		"query":      {"q=web", map[string]any{"query": "web"}},
		"type":       {"q=web&type=ec2_instance", map[string]any{"type": "ec2_instance"}},
		"provider":   {"q=web&provider=gcp", map[string]any{"provider": "gcp"}},
		"region":     {"q=web&region=eu-west-1", map[string]any{"region": "eu-west-1"}},
		"account_id": {"q=web&account_id=111", map[string]any{"account_id": "111"}},
		"exposed":    {"q=web&exposed=true", map[string]any{"exposed": true}},
		"min_score":  {"q=web&min_score=60", map[string]any{"min_score": 60}},
		"combined":   {"q=web&type=ec2_instance&min_score=70&account_id=111", map[string]any{"type": "ec2_instance", "min_score": 70, "account_id": "111"}},
		"first page": {"q=web&limit=2", map[string]any{"limit": 2}},
		"next page":  {"q=web&limit=2&cursor=" + url.QueryEscape(cursor), map[string]any{"limit": 2, "cursor": cursor}},
	} {
		t.Run(name, func(t *testing.T) {
			wantIDs, wantNext, status := restAssets(t, repo, tc.query)
			require.Equal(t, http.StatusOK, status)
			got := callSearchAssets(t, viewerCtx(), h, tc.args)
			assert.Equal(t, wantIDs, got.ids)
			assert.Equal(t, wantNext, got.next)
		})
	}
}

func TestSearchAssets_RefusesWhatRESTRefuses(t *testing.T) {
	repo := testAssets()
	h, _ := assetsHandler(repo)
	for name, tc := range map[string]struct {
		query string
		args  map[string]any
	}{
		"min_score": {"q=web&min_score=-1", map[string]any{"min_score": -1}},
		"cursor":    {"q=web&cursor=junk", map[string]any{"cursor": "junk"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, status := restAssets(t, repo, tc.query)
			require.Equal(t, http.StatusBadRequest, status)
			tc.args["query"] = "web"
			resp := rpc(t, h, toolCall(t, "search_assets", tc.args))
			require.NotNil(t, resp.Error)
			assert.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}
}

func TestGetAssetSummary_MatchesREST(t *testing.T) {
	h, svc := assetsHandler(testAssets())
	rec := httptest.NewRecorder()
	asset.NewHandler(svc, nil).Summary(rec, httptest.NewRequest(http.MethodGet, "/api/assets/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var rest map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rest))
	assert.Equal(t, rest, fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_asset_summary", map[string]any{}))))
}

// facetsByKind serves fixed filter counts and records the kind each read asked.
type facetsByKind struct{ kinds *[]asset.Kind }

func (f facetsByKind) Facets(_ context.Context, kind asset.Kind) (asset.Facets, error) {
	*f.kinds = append(*f.kinds, kind)
	return asset.Facets{Kind: kind, Owners: []asset.FacetCount{{Value: "payments", Count: 2}}, OwnersKnown: true}, nil
}

func (f facetsByKind) TagValues(_ context.Context, _ string, kind asset.Kind) ([]asset.FacetCount, bool, error) {
	*f.kinds = append(*f.kinds, kind)
	return []asset.FacetCount{{Value: "payments", Count: 2}}, false, nil
}

// get_asset_summary returns the Assets page's filter counts within the kind
// tab, as GET /api/assets/facets?kind= and /tag-values?kind= do, so an agent
// reads the numbers a person sees beside the filters.
func TestGetAssetSummary_FacetsAndTagValuesScopeByKind(t *testing.T) {
	var kinds []asset.Kind
	h, _ := assetsHandler(testAssets())
	h.WithAssetFacets(facetsByKind{kinds: &kinds})
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_asset_summary",
		map[string]any{"kind": "resource", "facets": true, "tag_key": "team"})))
	assert.Equal(t, []asset.Kind{asset.KindResource, asset.KindResource}, kinds)
	assert.Contains(t, out, "summary")
	assert.Equal(t, asMap(t, asset.NewFacetsResponse(asset.Facets{Kind: asset.KindResource,
		Owners: []asset.FacetCount{{Value: "payments", Count: 2}}, OwnersKnown: true})), out["facets"])
	assert.Equal(t, asMap(t, asset.NewTagValuesResponse("team", []asset.FacetCount{{Value: "payments", Count: 2}}, false)), out["tag_values"])

	for _, args := range []map[string]any{{"kind": "planet", "facets": true}, {"kind": "resource"}} {
		resp := rpcCtx(t, viewerCtx(), h, toolCall(t, "get_asset_summary", args))
		require.NotNil(t, resp.Error, "%v", args)
		assert.Equal(t, codeInvalidParams, resp.Error.Code)
	}
}
