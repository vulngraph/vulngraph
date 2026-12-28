package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/kevwatch"
	"github.com/vulngraph/vulngraph/internal/app/savedquery"
)

type fakeKEV struct{ gotLimit *int }

func (f fakeKEV) FeedStatus(context.Context) kevwatch.RefreshStatus {
	return kevwatch.RefreshStatus{Reason: "kev_feed_disabled"}
}

func (f fakeKEV) Recent(_ context.Context, limit int) ([]kevwatch.Addition, error) {
	*f.gotLimit = limit
	return []kevwatch.Addition{{CVEID: "CVE-2026-0001", Name: "Example RCE", OpenFindings: 3,
		DateAdded: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), DetectedAt: time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)}}, nil
}

func TestListKEVAdditions(t *testing.T) {
	limit := -1
	h := newHandler().WithKEVAdditions(fakeKEV{gotLimit: &limit})
	got := fencedBody(t, callTool(t, viewerCtx(), h, toolListKEVAdditions, nil))
	require.Equal(t, 0, limit, "no limit is the service default")
	require.Equal(t, false, got["kev_known"])
	require.Equal(t, "kev_feed_disabled", got["kev_unknown_reason"])
	add := got["additions"].([]any)[0].(map[string]any)
	require.Equal(t, "CVE-2026-0001", add["cve_id"])
	require.EqualValues(t, 3, add["open_findings_at_detection"])
	require.Equal(t, "2026-12-20T00:00:00Z", add["date_added"])

	fencedBody(t, callTool(t, viewerCtx(), h, toolListKEVAdditions, map[string]any{"limit": 10}))
	require.Equal(t, 10, limit)
	requireRPCError(t, callTool(t, viewerCtx(), h, toolListKEVAdditions, map[string]any{"limit": 201}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), h, toolListKEVAdditions, map[string]any{"limit": 0}), codeInvalidParams)
	requireRefusedWhenScoped(t, h, scopedViewer(), toolListKEVAdditions, nil)
}

type fakeQueryHealth struct{ err error }

func (f fakeQueryHealth) QueryHealthReport(context.Context) ([]explore.QueryHealth, error) {
	return []explore.QueryHealth{{Name: "dns_chain_exposure", Healthy: true, Probed: true, Empty: true},
		{Name: "attack_path_check", Probed: false, NotProbedReason: explore.NotProbedParams},
		{Name: "blast_radius", Probed: false, NotProbedReason: explore.NotProbedGoWalk},
		{Name: "supply_chain_exposure", Probed: false, NotProbedReason: explore.NotProbedInventory}}, f.err
}

func TestGetGraphStats_QueryHealth(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, fakeGraphStats{}, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithGraphExamples(graphstore.AgentExamples())
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}), codeInvalidParams)

	h.WithQueryHealth(fakeQueryHealth{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}))
	health := got["query_health"].([]any)
	require.Len(t, health, 2, "only the queries run_cypher example_id runs")
	require.Equal(t, true, health[0].(map[string]any)["empty"])
	require.Equal(t, false, health[1].(map[string]any)["probed"], "a parameterised query is unmeasured")
	require.Equal(t, explore.NotProbedParams, health[1].(map[string]any)["not_probed_reason"])
	require.EqualValues(t, 2, got["query_health_omitted"])
	for _, row := range health {
		name := row.(map[string]any)["name"].(string)
		_, ok := h.exampleByID(name)
		require.True(t, ok, "%s is listed but run_cypher cannot run it", name)
	}

	plain := fencedBody(t, callTool(t, viewerCtx(), h, "get_graph_stats", nil))
	require.NotContains(t, plain, "query_health")

	h.WithQueryHealth(fakeQueryHealth{err: explore.ErrEngineUnavailable})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}))
}

type fakeConnDetails struct{}

func (fakeConnDetails) OrgAccountsListing(_ context.Context, id string) (connector.OrgAccountListing, error) {
	switch id {
	case "org":
		return connector.OrgAccountListing{DiscoveryKnown: true, Accounts: []connector.OrgAccount{{AccountID: "111111111111", Name: "prod", Email: "aws-prod@example.com", OUPath: "/Root/Prod", Status: "connected"}}}, nil
	case "unread":
		return connector.OrgAccountListing{Reason: "discovery has not completed"}, nil
	case "c1":
		return connector.OrgAccountListing{}, connector.ErrNotOrgConnector
	}
	return connector.OrgAccountListing{}, connector.ErrNotFound
}

// list_connectors adds an AWS Organization's accounts on request, without
// their emails, as the Organizations panel lists them.
func TestListConnectors_OrgAccounts(t *testing.T) {
	requireRPCError(t, callTool(t, viewerCtx(), everyToolHandler(), "list_connectors", map[string]any{"org_connector_id": "org"}), codeInvalidParams)

	h := everyToolHandler().WithConnectorDetails(fakeConnDetails{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_connectors", nil))
	require.NotContains(t, got, "org_accounts")

	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_connectors", map[string]any{"org_connector_id": "org"}))
	acct := got["org_accounts"].([]any)[0].(map[string]any)
	require.Equal(t, "/Root/Prod", acct["ou_path"])
	require.Empty(t, acct["email"], "an account email is left out")
	require.Equal(t, true, got["org_accounts_known"])
	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_connectors", map[string]any{"org_connector_id": "unread"}))
	require.Equal(t, false, got["org_accounts_known"])
	require.Equal(t, "discovery has not completed", got["org_accounts_reason"])

	requireRPCError(t, callTool(t, viewerCtx(), h, "list_connectors", map[string]any{"org_connector_id": "c1"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_connectors", map[string]any{"org_connector_id": "nope"}), codeInvalidParams)
}

type fakeFacets struct{}

func (fakeFacets) Facets(context.Context, asset.Kind) (asset.Facets, error) {
	return asset.Facets{FacetDims: asset.FacetDims{Total: 5, ByType: map[string]int{"s3_bucket": 5}}, OwnersKnown: true,
		Owners: []asset.FacetCount{{Value: "payments", Count: 2}}}, nil
}

func (fakeFacets) TagValues(context.Context, string, asset.Kind) ([]asset.FacetCount, bool, error) {
	return nil, false, nil
}

func TestGetAssetSummary_Facets(t *testing.T) {
	h := newHandler().WithAssetSummary(&memAssetRepoSummary{})
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_asset_summary", map[string]any{"facets": true}), codeInvalidParams)
	h.WithAssetFacets(fakeFacets{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_summary", map[string]any{"facets": true}))
	require.Equal(t, asMap(t, asset.NewFacetsResponse(asset.Facets{FacetDims: asset.FacetDims{Total: 5, ByType: map[string]int{"s3_bucket": 5}},
		OwnersKnown: true, Owners: []asset.FacetCount{{Value: "payments", Count: 2}}})), got["facets"])
	require.Contains(t, got, "summary")
}

func TestGetDSPMSummary_LensAddsStores(t *testing.T) {
	stores := explore.Result{Nodes: []explore.Node{{ID: "arn:aws:s3:::data", Type: "s3_bucket"}, {ID: "dataclass:pii", Type: "data_class"}},
		Edges: []explore.Edge{{SrcID: "arn:aws:s3:::data", DstID: "dataclass:pii", EdgeType: "ContainsData"}}}
	h := newHandler().WithDSPMSummary(fakeRunner{res: stores, log: &reads{}}).WithCypherLimit(unlimited{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_dspm_summary", map[string]any{"lens": "public-confirmed"}))
	require.Equal(t, "public-confirmed", got["lens"])
	require.Len(t, got["stores"], 1)
	require.Len(t, got["classes"], 1)
	require.Contains(t, got, "summary")
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", map[string]any{"lens": "everything"}), codeInvalidParams)
}

// lens=all over the response cap showed nothing, not even the summary: the
// ranking is handed over limit stores at a time, and every store of it is
// reachable by following next_cursor.
func TestGetDSPMSummary_PagesTheLensStores(t *testing.T) {
	var res explore.Result
	for i := range 5 {
		id := fmt.Sprintf("store-%d", i)
		res.Nodes = append(res.Nodes, explore.Node{ID: id, Type: "s3_bucket"})
		res.Edges = append(res.Edges, explore.Edge{SrcID: id, DstID: "dataclass:pii", EdgeType: "ContainsData"})
	}
	res.Nodes = append(res.Nodes, explore.Node{ID: "dataclass:pii", Type: "data_class"})
	h := newHandler().WithDSPMSummary(fakeRunner{res: res, log: &reads{}}).WithCypherLimit(unlimited{})

	var seen []string
	args := map[string]any{"lens": "all", "limit": 2}
	for range 5 {
		got := fencedBody(t, callTool(t, viewerCtx(), h, "get_dspm_summary", args))
		require.Contains(t, got, "summary")
		require.EqualValues(t, 5, got["ranked_stores"])
		for _, s := range got["stores"].([]any) {
			seen = append(seen, s.(map[string]any)["id"].(string))
		}
		require.Len(t, got["edges"], len(got["stores"].([]any)), "each page carries its own stores' edges only")
		next, ok := got["next_cursor"].(string)
		if !ok {
			break
		}
		args["cursor"] = next
	}
	require.Equal(t, []string{"store-0", "store-1", "store-2", "store-3", "store-4"}, seen)

	// Stores too large for a page of the limit: the page is cut store by store
	// under the response cap, next_cursor names the first store left out, and
	// no edge of a cut store remains, so following the cursor reads every store
	// exactly once.
	var big explore.Result
	for i := range 60 {
		id := fmt.Sprintf("big-%02d", i)
		big.Nodes = append(big.Nodes, explore.Node{ID: id, Type: "s3_bucket", Name: strings.Repeat("x", 4000)})
		big.Edges = append(big.Edges, explore.Edge{SrcID: id, DstID: "dataclass:pii", EdgeType: "ContainsData"})
	}
	big.Nodes = append(big.Nodes, explore.Node{ID: "dataclass:pii", Type: "data_class"})
	hb := newHandler().WithDSPMSummary(fakeRunner{res: big, log: &reads{}}).WithCypherLimit(unlimited{})
	seen = nil
	args = map[string]any{"lens": "all", "limit": maxDSPMStoreLimit}
	for range 60 {
		got := fencedBody(t, callTool(t, viewerCtx(), hb, "get_dspm_summary", args))
		require.NotContains(t, got, truncatedKey, "the page is cut before the response cap has to")
		page := got["stores"].([]any)
		require.Less(t, len(page), 60, "60 stores of 4 KB do not fit one answer")
		ids := map[string]bool{}
		for _, s := range page {
			id := s.(map[string]any)["id"].(string)
			ids[id] = true
			seen = append(seen, id)
		}
		for _, e := range got["edges"].([]any) {
			require.True(t, ids[e.(map[string]any)["src_id"].(string)], "an edge of a cut store is dropped with it")
		}
		next, ok := got["next_cursor"].(string)
		if !ok {
			break
		}
		args["cursor"] = next
	}
	require.Len(t, seen, 60)
	require.Equal(t, "big-00", seen[0])
	require.Equal(t, "big-59", seen[59])

	for name, bad := range map[string]map[string]any{
		"limit 0":             {"lens": "all", "limit": 0},
		"limit over the max":  {"lens": "all", "limit": maxDSPMStoreLimit + 1},
		"cursor not a rank":   {"lens": "all", "cursor": "abc"},
		"cursor negative":     {"lens": "all", "cursor": "-1"},
		"limit without lens":  {"limit": 5},
		"cursor without lens": {"cursor": "2"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", bad), codeInvalidParams)
		})
	}
}

func TestListSavedQueries_RunHistory(t *testing.T) {
	ran := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	log := &reads{}
	f := fakeSavedQueries{qs: []savedquery.SavedQuery{{ID: "q1", Name: "Public buckets", Cypher: "MATCH (a:Asset) RETURN a LIMIT 5"}},
		runs: []savedquery.Run{{ID: "r1", SavedQueryID: "q1", RanAt: ran, NodeCount: 4, Trigger: "schedule"}}, log: log}
	h := newHandler().WithSavedQueries(f)
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_saved_queries", map[string]any{"id": "q1"}))
	run := got["runs"].([]any)[0].(map[string]any)
	require.Equal(t, "2026-12-08T03:00:00Z", run["ran_at"])
	require.EqualValues(t, 4, run["node_count"])
	require.Contains(t, log.got(), "ListRuns q1 50")
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_saved_queries", map[string]any{"id": "nope"}), codeInvalidParams)
}
