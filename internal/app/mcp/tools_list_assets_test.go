package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// fakeLister records the request and answers one package row with an owner
// and a footprint.
type fakeLister struct {
	req asset.ListRequest
	err error
}

func (f *fakeLister) Page(_ context.Context, req asset.ListRequest) (asset.Page, error) {
	f.req = req
	if f.err != nil {
		return asset.Page{}, f.err
	}
	return asset.Page{Items: []asset.ListedAsset{{
		Asset:      asset.Asset{ID: "pkg:deb/debian/curl@8", Name: "curl", Type: "package"},
		OwnerKnown: true, Owner: asset.Ownership{Team: "payments", Source: asset.OwnerSourceTag},
		Footprint: &asset.Footprint{Images: 3, Running: asset.RunningYes}, FootprintKnown: true,
	}}}, nil
}

func (f *fakeLister) Footprint(context.Context, asset.Asset) (asset.Footprint, error) {
	return asset.Footprint{Images: 2, Running: asset.RunningNo}, nil
}

func listAssetsHandler(l AssetLister) *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithAssetList(l)
}

// list_assets takes the page's search and filters, arrays included, and
// hands them to the same parser the REST list uses.
func TestListAssets_ArgsReachTheList(t *testing.T) {
	l := &fakeLister{}
	h := listAssetsHandler(l)
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "list_assets", map[string]any{
		"query": "10.1.0.0/16", "account_id": []any{"111", "222"}, "tag": []any{"team=payments"},
		"kind": "resource", "sort": "risk", "kev": true, "running": "yes", "limit": 100,
	})))
	require.Len(t, out["items"], 1)
	assert.Equal(t, asset.SearchCIDR, l.req.Term.Kind)
	assert.Equal(t, []string{"111", "222"}, l.req.Accounts)
	assert.Equal(t, []asset.TagFilter{{Key: "team", Value: "payments", HasValue: true}}, l.req.Tags)
	assert.Equal(t, asset.KindResource, l.req.Kind)
	assert.Equal(t, asset.RankByRisk, l.req.Rank)
	assert.True(t, l.req.Risk.KEV)
	assert.Equal(t, asset.RunningYes, l.req.Running.State)
	assert.Equal(t, 100, l.req.Limit)
	row := out["items"].([]any)[0].(map[string]any)
	assert.Equal(t, true, row["owner_known"])
	assert.Equal(t, true, row["footprint"].(map[string]any)["known"])
}

// A filter set too large to evaluate reaches an agent as the REST list says
// it: invalid params, naming what to narrow.
func TestListAssets_FilterSetTooLarge(t *testing.T) {
	resp := rpc(t, listAssetsHandler(&fakeLister{err: fmt.Errorf("Page: %w", asset.ErrFilterSetTooLarge)}),
		toolCall(t, "list_assets", map[string]any{"running": "yes"}))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
	assert.Contains(t, resp.Error.Message, asset.FilterSetTooLargeDetail)
}

func TestListAssets_InvalidParams(t *testing.T) {
	h := listAssetsHandler(&fakeLister{})
	for name, args := range map[string]map[string]any{
		"cidr too broad":  {"query": "10.0.0.0/4"},
		"kind unknown":    {"kind": "database"},
		"account number":  {"account_id": 5},
		"tag not strings": {"tag": []any{1}},
		"sort unknown":    {"sort": "age"},
		// A false would read as "only assets without it" yet list every asset.
		"kev false":      {"kev": false},
		"must_fix false": {"must_fix": false},
		// A limit clamped silently is a page of a size nobody asked for.
		"limit 0":            {"limit": 0},
		"limit negative":     {"limit": -1},
		"limit over the max": {"limit": 101},
	} {
		resp := rpc(t, h, toolCall(t, "list_assets", args))
		require.NotNil(t, resp.Error, name)
		assert.Equal(t, codeInvalidParams, resp.Error.Code, name)
	}
	for _, limit := range []int{1, 100} {
		resp := rpc(t, h, toolCall(t, "list_assets", map[string]any{"limit": limit}))
		require.Nil(t, resp.Error, "limit %d", limit)
	}
	resp := rpc(t, listAssetsHandler(&fakeLister{err: asset.ErrBadCursor}), toolCall(t, "list_assets", map[string]any{}))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code, "a refused cursor is the caller's error")
}

// An account-limited caller is limited to its accounts and shown no owner or
// footprint, which span every account.
func TestListAssets_AccountScopedWithholdsCrossAccountParts(t *testing.T) {
	l := &fakeLister{}
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	out := fencedBody(t, rpcCtx(t, ctx, listAssetsHandler(l), toolCall(t, "list_assets", map[string]any{})))
	assert.Equal(t, []string{"111"}, l.req.AccountIn)
	row := out["items"].([]any)[0].(map[string]any)
	assert.NotContains(t, row, "owner")
	assert.Equal(t, false, row["owner_known"])
	fp := row["footprint"].(map[string]any)
	assert.Equal(t, false, fp["known"])
	assert.Equal(t, "unknown", fp["running"])
}

// partialLister answers an empty page the bounded environment scan cut short.
type partialLister struct{ fakeLister }

func (p *partialLister) Page(context.Context, asset.ListRequest) (asset.Page, error) {
	return asset.Page{NextCursor: "next", ScanPartial: true}, nil
}

// list_assets environment=prod returned items [] with a cursor and an
// undocumented scan_partial, which an agent read as "no prod assets". The
// result and the tool description now say the page is not the end.
func TestListAssets_ScanPartialEmptyPageSaysKeepPaging(t *testing.T) {
	h := listAssetsHandler(&partialLister{})
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "list_assets", map[string]any{"environment": "prod"})))
	assert.Empty(t, out["items"])
	assert.Equal(t, true, out["scan_partial"])
	assert.Equal(t, "next", out["next_cursor"])
	assert.Equal(t, scanPartialNote, out["scan_partial_note"])

	full := fencedBody(t, rpcCtx(t, viewerCtx(), listAssetsHandler(&fakeLister{}), toolCall(t, "list_assets", map[string]any{})))
	assert.NotContains(t, full, "scan_partial_note", "a scan that filled the page carries no note")

	desc := h.tools["list_assets"].Description
	assert.Contains(t, desc, "scan_partial")
	assert.Contains(t, desc, "not the end")
}
