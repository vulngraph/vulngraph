package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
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

func TestGetGraphStats_NeverBuiltGraphIsNotReadyAndHasNoAge(t *testing.T) {
	got := callGraphStats(t, fakeGraphStats{})
	require.Equal(t, "not_ready", got["state"])
	require.Nil(t, got["stale_seconds"], "no build, no age: never zero")
	require.Nil(t, got["worker_capacity"], "capacity not reported is null, not idle")
}
