package mcp

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/kevwatch"
	"github.com/vulngraph/vulngraph/internal/app/savedquery"
)

type fakeKEV struct{ gotLimit *int }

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
		{Name: "attack_path_check", Probed: false}}, f.err
}

func TestGetGraphStats_QueryHealth(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, fakeGraphStats{}, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}), codeInvalidParams)

	h.WithQueryHealth(fakeQueryHealth{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}))
	health := got["query_health"].([]any)
	require.Len(t, health, 2)
	require.Equal(t, true, health[0].(map[string]any)["empty"])
	require.Equal(t, false, health[1].(map[string]any)["probed"], "a parameterised query is unmeasured")

	plain := fencedBody(t, callTool(t, viewerCtx(), h, "get_graph_stats", nil))
	require.NotContains(t, plain, "query_health")

	h.WithQueryHealth(fakeQueryHealth{err: explore.ErrEngineUnavailable})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_graph_stats", map[string]any{"query_health": true}))
}

type fakeConnDetails struct{}

func (fakeConnDetails) OrgAccounts(_ context.Context, id string) ([]connector.OrgAccount, error) {
	switch id {
	case "org":
		return []connector.OrgAccount{{AccountID: "111111111111", Name: "prod", Email: "aws-prod@example.com", OUPath: "/Root/Prod", Status: "connected"}}, nil
	case "c1":
		return nil, connector.ErrNotOrgConnector
	}
	return nil, connector.ErrNotFound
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
	stores := explore.Result{Nodes: []explore.Node{{ID: "arn:aws:s3:::data", Type: "s3_bucket"}, {ID: "dataclass:pii", Type: "data_class"}}}
	h := newHandler().WithDSPMSummary(fakeRunner{res: stores, log: &reads{}}).WithCypherLimit(unlimited{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_dspm_summary", map[string]any{"lens": "public-confirmed"}))
	require.Equal(t, "public-confirmed", got["lens"])
	require.Len(t, got["stores"].(map[string]any)["nodes"], 2)
	require.Contains(t, got, "summary")
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", map[string]any{"lens": "everything"}), codeInvalidParams)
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
