package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
)

type recordingAssets struct {
	fakeAssets
	got *asset.Filter
}

func (r recordingAssets) List(_ context.Context, f asset.Filter) ([]asset.Asset, error) {
	*r.got = f
	return nil, nil
}

type recordingFindings struct{ got *finding.Filter }

func (recordingFindings) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (r recordingFindings) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	*r.got = f
	return nil, nil
}

type recordingCypher struct{ nodes, edges *int }

func (r recordingCypher) RunCypher(_ context.Context, _ string, maxNodes, maxEdges int) (explore.Result, error) {
	*r.nodes, *r.edges = maxNodes, maxEdges
	return explore.Result{}, nil
}

type missingFindingCtx struct{}

func (missingFindingCtx) Context(context.Context, string) (findingctx.FindingContext, error) {
	return findingctx.FindingContext{}, fmt.Errorf("Context: %w", finding.ErrNotFound)
}

// noTranslatorGraph is the explorer of a deployment with no LLM provider.
type noTranslatorGraph struct{ fakeGraph }

func (noTranslatorGraph) Translate(context.Context, string) (explore.GraphQuerySpec, error) {
	return explore.GraphQuerySpec{}, explore.ErrTranslateUnavailable
}

func (noTranslatorGraph) TranslateAndRunCypher(context.Context, explore.CypherRunner, string, int, int) (explore.Result, explore.CypherTranslation, error) {
	return explore.Result{}, explore.CypherTranslation{}, explore.ErrTranslateUnavailable
}

func TestSearchAssets_Limit(t *testing.T) {
	for name, tc := range map[string]struct {
		limit any
		want  int
		bad   bool
	}{
		"absent":       {nil, 10, false},
		"zero":         {0, 0, true},
		"negative":     {-5, 0, true},
		"in range":     {7, 7, false},
		"at max":       {50, 50, false},
		"over max":     {500, 0, true},
		"string":       {"25", 0, true},
		"boolean":      {true, 0, true},
		"fractional":   {7.9, 7, false},
		"explicit one": {1, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			var got asset.Filter
			h := NewHandler(recordingAssets{got: &got}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
				WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
			args := map[string]any{"query": "web"}
			if tc.limit != nil {
				args["limit"] = tc.limit
			}
			resp := rpc(t, h, toolCall(t, "search_assets", args))
			if tc.bad {
				require.NotNil(t, resp.Error)
				require.Equal(t, codeInvalidParams, resp.Error.Code)
				return
			}
			require.Nil(t, resp.Error)
			require.Equal(t, tc.want, got.Limit)
		})
	}
}

func TestMissingRequiredArguments_AreInvalidParams(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, &fakeCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
	for name, tc := range map[string]struct {
		tool string
		args map[string]any
	}{
		"search_assets absent":    {"search_assets", map[string]any{}},
		"search_assets empty":     {"search_assets", map[string]any{"query": ""}},
		"search_assets non-text":  {"search_assets", map[string]any{"query": 5}},
		"run_cypher absent":       {"run_cypher", map[string]any{}},
		"run_cypher empty":        {"run_cypher", map[string]any{"query": ""}},
		"graph_query absent":      {"graph_query", map[string]any{}},
		"graph_query blank":       {"graph_query", map[string]any{"question": "   "}},
		"graph_query non-text":    {"graph_query", map[string]any{"question": []string{"x"}}},
		"run_cypher bad max_node": {"run_cypher", map[string]any{"query": "MATCH (n) RETURN n", "max_nodes": "9"}},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpc(t, h, toolCall(t, tc.tool, tc.args))
			require.NotNil(t, resp.Error, "a caller mistake is invalid params, not a generic tool failure")
			require.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}
}

func TestUnknownIDs_AreInvalidParams(t *testing.T) {
	missingAsset := fakeAssets{err: fmt.Errorf("GetInventory: %w", asset.ErrNotFound)}
	for name, tc := range map[string]struct {
		h    *Handler
		tool string
		args map[string]any
	}{
		"asset unscoped": {
			NewHandler(missingAsset, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil),
			"get_asset_context", map[string]any{"asset_id": "i-nope"},
		},
		"finding unscoped": {
			NewHandler(fakeAssets{}, fakeFindings{}, missingFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil),
			"get_finding_context", map[string]any{"finding_id": "f-nope"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpc(t, tc.h.WithLimits(unlimited{}, unlimited{}), toolCall(t, tc.tool, tc.args))
			require.NotNil(t, resp.Error)
			require.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}

	t.Run("asset scoped", func(t *testing.T) {
		h := NewHandler(scopedAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
		resp := rpcCtx(t, limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}}), h, toolCall(t, "get_asset_context", map[string]any{"asset_id": "missing"}))
		require.NotNil(t, resp.Error)
		require.Equal(t, codeInvalidParams, resp.Error.Code)
	})
}

func TestListFindings_Severity(t *testing.T) {
	for name, tc := range map[string]struct {
		severity any
		want     finding.Severity
		bad      bool
	}{
		"absent":    {nil, "", false},
		"lowercase": {"high", finding.SeverityHigh, false},
		"uppercase": {"HIGH", finding.SeverityHigh, false},
		"mixed":     {"Critical", finding.SeverityCritical, false},
		"bogus":     {"bogus", "", true},
		"empty":     {"", "", true},
		"number":    {3, "", true},
		"list":      {[]string{"high"}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			var got finding.Filter
			h := NewHandler(fakeAssets{}, recordingFindings{got: &got}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
				WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
			args := map[string]any{}
			if tc.severity != nil {
				args["severity"] = tc.severity
			}
			resp := rpc(t, h, toolCall(t, "list_findings", args))
			if tc.bad {
				require.NotNil(t, resp.Error)
				require.Equal(t, codeInvalidParams, resp.Error.Code)
				return
			}
			require.Nil(t, resp.Error)
			require.Equal(t, tc.want, got.Severity)
		})
	}
}

func TestRunCypher_CapsFollowREST(t *testing.T) {
	for name, tc := range map[string]struct {
		nodes, edges         any
		wantNodes, wantEdges int
	}{
		"absent":       {nil, nil, 500, 2000},
		"zero":         {0, 0, 500, 2000},
		"negative":     {-1, -1, 500, 2000},
		"in range":     {100, 300, 100, 300},
		"at the cap":   {2000, 5000, 2000, 5000},
		"over the cap": {99999, 99999, 2000, 5000},
	} {
		t.Run(name, func(t *testing.T) {
			var nodes, edges int
			h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, recordingCypher{&nodes, &edges}, nil, &fakeSuppress{}, nil, nil, nil).
				WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
			args := map[string]any{"query": "MATCH (n) RETURN n LIMIT 1"}
			if tc.nodes != nil {
				args["max_nodes"], args["max_edges"] = tc.nodes, tc.edges
			}
			resp := rpc(t, h, toolCall(t, "run_cypher", args))
			require.Nil(t, resp.Error)
			require.Equal(t, tc.wantNodes, nodes)
			require.Equal(t, tc.wantEdges, edges)
		})
	}
}

func TestGraphQuery_NoTranslator_SaysSo(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, noTranslatorGraph{}, &fakeCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
	resp := rpc(t, h, toolCall(t, "graph_query", map[string]any{"question": "which buckets are public?"}))
	requireToolError(t, resp)
	require.Equal(t, "graph_query unavailable: no LLM provider configured; use run_cypher", toolErrorText(t, resp))
}
