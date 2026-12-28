package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

type fakeGraphStats struct{ health explore.GraphHealth }

func (fakeGraphStats) NodeCounts(context.Context) (assets, roles, repos int64, err error) {
	return 7, 2, 1, nil
}

func (f fakeGraphStats) GraphHealth(context.Context) (explore.GraphHealth, error) {
	return f.health, nil
}

func callGraphStats(t *testing.T, stats GraphStats) map[string]any {
	t.Helper()
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, stats, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_graph_stats","arguments":{}}}`)
	require.Nil(t, resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	body := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text), promptfence.Open), promptfence.Close)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(body)), &out))
	return out
}

// get_graph_stats reports the engine's own build state: it used to answer
// ready: true whenever the counts query did not error, including for a graph
// that was never built.
func TestGetGraphStats_ReportsMeasuredReadiness(t *testing.T) {
	out := callGraphStats(t, fakeGraphStats{})
	require.Equal(t, false, out["ready"], "a never-built graph is not ready")
	require.Contains(t, out, "last_built_at")
	require.Nil(t, out["last_built_at"], "an unknown build time is null, never now")

	built := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	out = callGraphStats(t, fakeGraphStats{health: explore.GraphHealth{Ready: true, NodeCount: 7, LastBuiltAt: built}})
	require.Equal(t, true, out["ready"])
	require.Equal(t, built.Format(time.RFC3339), out["last_built_at"])
	require.Equal(t, map[string]any{"assets": 7.0, "roles": 2.0, "repos": 1.0}, out["nodes"])
}

// get_graph_stats carries the fields of GET /api/graph/status, so an agent can
// tell a draining, empty or never-built graph from a healthy one.
func TestGetGraphStats_CarriesTheGraphStatusFields(t *testing.T) {
	since := time.Date(2026, 10, 1, 11, 0, 0, 0, time.UTC)
	built := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	capacity := &worklimit.Status{State: "limited", Reason: "memory pressure", LimitedSince: since, Deferred: 4}
	stats := fakeGraphStats{health: explore.GraphHealth{Ready: true, NodeCount: 7, LastBuiltAt: built, WorkerCapacity: capacity}}

	got := callGraphStats(t, stats)

	rest := explore.NewHandler(nil, fakeRunner{log: &reads{}}).WithNodeStats(stats)
	want := restBody(t, rest.Status, "/api/graph/status").(map[string]any)
	require.Equal(t, want["state"], got["state"])
	require.Equal(t, want["node_count"], got["node_count"])
	require.Equal(t, want["worker_capacity"], got["worker_capacity"])
	require.InDelta(t, want["stale_seconds"], got["stale_seconds"], 2)

	require.Equal(t, "ready", got["state"])
	capGot := got["worker_capacity"].(map[string]any)
	require.Equal(t, "limited", capGot["state"])
	require.Equal(t, "memory pressure", capGot["reason"])
	require.Equal(t, since.Format(time.RFC3339), capGot["limited_since"])
	require.Equal(t, true, got["ready"], "the keys the tool always returned are kept")
	require.Equal(t, built.Format(time.RFC3339), got["last_built_at"])
}

// The Graph page shows whether the build is behind its sweep cadence; the tool
// reports the same verdict, from the same GraphStatus, so the two never differ.
func TestGetGraphStats_SaysWhetherTheBuildIsBehind(t *testing.T) {
	built := time.Now().Add(-2 * time.Hour).UTC()
	stats := fakeGraphStats{health: explore.GraphHealth{Ready: true, NodeCount: 7, LastBuiltAt: built, RefreshInterval: 30 * time.Minute}}
	got := callGraphStats(t, stats)
	rest := explore.NewHandler(nil, fakeRunner{log: &reads{}}).WithNodeStats(stats)
	want := restBody(t, rest.Status, "/api/graph/status").(map[string]any)
	require.Equal(t, true, got["behind"])
	require.Equal(t, want["behind"], got["behind"])
	require.Equal(t, 1800., got["refresh_interval_seconds"])
	require.Equal(t, want["refresh_interval_seconds"], got["refresh_interval_seconds"])

	unknown := callGraphStats(t, fakeGraphStats{health: explore.GraphHealth{Ready: true, NodeCount: 7, LastBuiltAt: built}})
	require.Nil(t, unknown["behind"], "an unreported cadence is an unknown lag, never not-behind")
}

func TestGetGraphStats_NeverBuiltGraphIsNotReadyAndHasNoAge(t *testing.T) {
	got := callGraphStats(t, fakeGraphStats{})
	require.Equal(t, "not_ready", got["state"])
	require.Nil(t, got["stale_seconds"], "no build, no age: never zero")
	require.Nil(t, got["worker_capacity"], "capacity not reported is null, not idle")
}

// typeCountCypher answers the per-label count queries get_graph_stats runs.
type typeCountCypher struct {
	err     error
	oddCell bool // answer a count cell that is not a number
	queries []string
}

func (c *typeCountCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	c.queries = append(c.queries, q)
	if c.err != nil {
		return explore.Result{}, c.err
	}
	switch {
	case c.oddCell:
		return explore.Result{Rows: []map[string]any{{"asset_type": "security_group", "c": "298"}}}, nil
	case strings.Contains(q, "(n:Asset)"):
		return explore.Result{Rows: []map[string]any{{"asset_type": "security_group", "c": float64(298)}, {"asset_type": "internet", "c": float64(1)}}}, nil
	case strings.Contains(q, "(n:Repo)"):
		return explore.Result{Rows: []map[string]any{{"c": int64(3)}}}, nil
	}
	return explore.Result{}, nil
}

type typeSummary struct{ err error }

func (s typeSummary) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"security_group": 368, "elastic_ip": 128, "github_repo": 3}}, s.err
}

func coverageOf(t *testing.T, cy *typeCountCypher, sum AssetSummarizer) map[string]any {
	t.Helper()
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, cy, fakeGraphStats{}, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{}).WithAssetSummary(sum)
	return fencedBody(t, callTool(t, viewerCtx(), h, "get_graph_stats", nil))
}

// get_graph_stats compares the graph with the inventory per type and states
// the load rule, so a type the graph prunes (elastic_ip 0 of 128) reads as
// pruned, not absent from the estate.
func TestGetGraphStats_ComparesLoadedWithInventoryPerType(t *testing.T) {
	cy := &typeCountCypher{}
	got := coverageOf(t, cy, typeSummary{})
	require.Equal(t, graphschema.LoadRule(), got["load_rule"])
	require.Equal(t, true, got["by_type_known"])
	byType := map[string]map[string]any{}
	for _, row := range got["by_type"].([]any) {
		r := row.(map[string]any)
		byType[r["type"].(string)] = r
	}
	require.Equal(t, map[string]any{"type": "security_group", "loaded": 298.0, "inventory": 368.0}, byType["security_group"])
	require.Equal(t, map[string]any{"type": "elastic_ip", "loaded": 0.0, "inventory": 128.0}, byType["elastic_ip"], "a pruned type is loaded 0 beside its inventory")
	require.Equal(t, 3.0, byType["github_repo"]["loaded"], "a label with one asset type counts as that type")
	require.NotContains(t, byType, "internet", "a sentinel is not inventory")
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	require.NotEmpty(t, cy.queries)
	for _, q := range cy.queries {
		require.NotContains(t, q, "Package", "a label run_cypher refuses is not queried")
		v := fencedBody(t, callTool(t, viewerCtx(), h, toolValidateCypher, map[string]any{"query": q}))
		require.Equalf(t, true, v["ok"], "%s: %v", q, v["errors"])
	}

	got = coverageOf(t, &typeCountCypher{err: errors.New("engine down")}, typeSummary{})
	require.Equal(t, false, got["by_type_known"])
	require.Empty(t, got["by_type"], "a half-read comparison is not shown")
	require.NotEmpty(t, got["by_type_reason"])
	got = coverageOf(t, &typeCountCypher{}, typeSummary{err: errors.New("clickhouse down")})
	require.Equal(t, false, got["by_type_known"])
	got = coverageOf(t, &typeCountCypher{oddCell: true}, typeSummary{})
	require.Equal(t, false, got["by_type_known"], "a count the server cannot read is unknown, not 0")
}
