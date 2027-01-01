package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphquery"
)

type traceTestGraph struct {
	nodes   []explore.Node
	edges   []explore.Edge
	queries []string
	fail    bool
}

func (g *traceTestGraph) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	g.queries = append(g.queries, q)
	if g.fail {
		return explore.Result{}, errors.New("graph down")
	}
	res := explore.Result{Nodes: g.nodes}
	for _, e := range g.edges {
		if strings.Contains(q, "[e:"+e.EdgeType+"]") {
			res.Edges = append(res.Edges, e)
		}
	}
	n := len(res.Edges)
	res.ResultRows = &n
	return res, nil
}

func traceTestCall(t *testing.T, h *Handler, ctx context.Context, args map[string]any) traceResult {
	t.Helper()
	v, err := h.tracePaths(ctx, args)
	require.NoError(t, err)
	return v.(traceResult)
}

func TestTracePathsInboundExposure(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{
		{ID: "app", Name: "application", AccountID: "1"},
		{ID: "lb", Name: "load balancer", AccountID: "1", Exposed: true},
		{ID: "internet", Type: "internet"},
	}, edges: []explore.Edge{{SrcID: "lb", DstID: "app", EdgeType: "Accesses"}, {SrcID: "lb", DstID: "internet", EdgeType: "ExposedToInternet"}}}
	h := &Handler{cypher: g}
	out := traceTestCall(t, h, context.Background(), map[string]any{"seed_ids": []any{"app"}, "mode": "inbound_exposure"})
	require.True(t, out.Honesty.PathsKnown)
	require.True(t, out.SummaryFlags.InternetReachable)
	require.Len(t, out.Paths, 1)
	require.Equal(t, []string{"app", "lb", "internet"}, []string{out.Paths[0].Hops[0].ID, out.Paths[0].Hops[1].ID, out.Paths[0].Hops[2].ID})
	require.Equal(t, "Accesses", out.Paths[0].Hops[1].Edge)
	for _, q := range g.queries {
		require.True(t, graphquery.IsReadOnly(q))
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(b), `{"honesty":`))
}

func TestTracePathsOutboundPrivilege(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{{ID: "app", AccountID: "1"}, {ID: "role", Type: "iam_role", AccountID: "1"}}, edges: []explore.Edge{{SrcID: "app", DstID: "role", EdgeType: "ExecutesAs"}}}
	a := asset.Asset{ID: "role", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "1", Metadata: map[string]string{asset.MetaAdminKnown: "false", asset.MetaAdminUnlessSCP: "true", asset.MetaIsAdmin: "true"}}
	h := &Handler{cypher: g, assets: contextAssets{rows: []asset.Asset{a}}}
	out := traceTestCall(t, h, context.Background(), map[string]any{"seed_ids": []any{"app"}, "mode": "outbound_privilege"})
	require.Len(t, out.Paths, 1)
	require.True(t, out.SummaryFlags.ReachesUnconfirmedAdmin)
	require.False(t, out.SummaryFlags.ReachesAdmin)
	require.True(t, out.Paths[0].Terminal.AdminUnlessSCP)
	require.NotNil(t, out.Paths[0].Terminal.AdminKnown)
	require.False(t, *out.Paths[0].Terminal.AdminKnown)
	require.Nil(t, out.Paths[0].Terminal.IsAdmin)
	a.Metadata = map[string]string{asset.MetaAdminKnown: "true", asset.MetaIsAdmin: "true"}
	h.assets = contextAssets{rows: []asset.Asset{a}}
	out = traceTestCall(t, h, context.Background(), map[string]any{"seed_ids": []any{"app"}, "mode": "outbound_privilege"})
	require.True(t, out.SummaryFlags.ReachesAdmin)
	require.False(t, out.SummaryFlags.ReachesUnconfirmedAdmin)
}

func TestTracePathsDataAndSecrets(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{{ID: "app", AccountID: "1"}, {ID: "secret", AccountID: "1"}}, edges: []explore.Edge{{SrcID: "app", DstID: "secret", EdgeType: "HoldsSecret"}}}
	out := traceTestCall(t, &Handler{cypher: g}, context.Background(), map[string]any{"seed_ids": []any{"app"}, "mode": "data_and_secrets"})
	require.True(t, out.SummaryFlags.ReachesSecrets)
	require.True(t, out.Honesty.LowerBound)
	require.Contains(t, out.Honesty.LowerBoundReasons, "IAM data-plane policies and SCPs are not fully modelled")
}

func TestTracePathsPointToPoint(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{{ID: "repo", AccountID: "1"}, {ID: "app", AccountID: "1"}, {ID: "role", AccountID: "2"}}, edges: []explore.Edge{{SrcID: "repo", DstID: "app", EdgeType: "DeploysToService"}, {SrcID: "app", DstID: "role", EdgeType: "ExecutesAs"}}}
	h := &Handler{cypher: g}
	args := map[string]any{"seed_ids": []any{"repo"}, "target_ids": []any{"role"}, "mode": "point_to_point"}
	out := traceTestCall(t, h, context.Background(), args)
	require.Len(t, out.Paths, 1)
	require.Equal(t, "role", out.Paths[0].Terminal.ID)
	require.Len(t, out.Paths[0].Hops, 3)
	require.True(t, out.SummaryFlags.CrossAccountHops)
	for _, q := range g.queries {
		validation := cypherlint.Validate(q)
		require.True(t, validation.OK, "%s: %+v", q, validation.Errors)
	}
	args["max_hops"] = 1
	out = traceTestCall(t, h, context.Background(), args)
	require.Empty(t, out.Paths)
	delete(args, "target_ids")
	_, err := h.tracePaths(context.Background(), args)
	require.ErrorIs(t, err, errInvalidParams)
}

func TestTracePathsUnavailable(t *testing.T) {
	out := traceTestCall(t, &Handler{}, context.Background(), map[string]any{"seed_ids": []any{"app"}})
	require.False(t, out.Honesty.PathsKnown)
	require.Contains(t, out.Honesty.Warnings, "graph unavailable")
	out = traceTestCall(t, &Handler{cypher: &traceTestGraph{fail: true}}, context.Background(), map[string]any{"seed_ids": []any{"app"}})
	require.False(t, out.Honesty.PathsKnown)
	require.Contains(t, out.Honesty.Warnings, "graph path query failed")
	_, err := (&Handler{}).tracePaths(context.Background(), map[string]any{})
	require.ErrorIs(t, err, errInvalidParams)
}

func TestTracePathsEstateScope(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{{ID: "app", AccountID: "1"}, {ID: "other", Name: "private", AccountID: "2"}, {ID: "safe", AccountID: "1"}}, edges: []explore.Edge{{SrcID: "app", DstID: "other", EdgeType: "ExecutesAs"}, {SrcID: "app", DstID: "safe", EdgeType: "ExecutesAs"}}}
	h := &Handler{cypher: g, assets: contextAssets{rows: []asset.Asset{{ID: "app", AccountID: "1"}, {ID: "safe", AccountID: "1"}, {ID: "other", AccountID: "2"}}}}
	s, ok := estatescope.New([]string{"1"})
	require.True(t, ok)
	ctx := estatescope.With(context.Background(), s)
	out := traceTestCall(t, h, ctx, map[string]any{"seed_ids": []any{"app"}, "mode": "outbound_privilege"})
	require.Len(t, out.Paths, 1)
	require.Equal(t, "safe", out.Paths[0].Terminal.ID)
	b, err := json.Marshal(out)
	require.NoError(t, err)
	require.NotContains(t, string(b), "private")
	_, err = h.tracePaths(ctx, map[string]any{"seed_ids": []any{"other"}, "mode": "outbound_privilege"})
	require.ErrorIs(t, err, errInvalidParams)
	_, err = h.tracePaths(ctx, map[string]any{"seed_ids": []any{"app"}, "target_ids": []any{"other"}, "mode": "point_to_point"})
	require.ErrorIs(t, err, errInvalidParams)
	_, err = h.tracePaths(ctx, map[string]any{"seed_ids": []any{"app"}, "repo": "org/repo"})
	require.ErrorIs(t, err, errInvalidParams)
	h.cypher = nil
	_, err = h.tracePaths(ctx, map[string]any{"seed_ids": []any{"other"}})
	require.ErrorIs(t, err, errInvalidParams)
}

func TestTracePathsBoundsAndEscaping(t *testing.T) {
	g := &traceTestGraph{nodes: []explore.Node{{ID: "a'b", AccountID: "1"}, {ID: "b", AccountID: "1"}}, edges: []explore.Edge{{SrcID: "a'b", DstID: "b", EdgeType: "HoldsSecret"}}}
	h := &Handler{cypher: g}
	out := traceTestCall(t, h, context.Background(), map[string]any{"seed_ids": []any{"a'b"}, "mode": "data_and_secrets", "max_bytes": 2048})
	require.Len(t, out.Paths, 1)
	require.Contains(t, g.queries[0], `'a\'b'`)
	require.True(t, graphquery.IsReadOnly(g.queries[0]))
	for _, args := range []map[string]any{
		{"seed_ids": []any{}}, {"seed_ids": []any{"\x00"}},
		{"seed_ids": []any{"a"}, "max_hops": 6}, {"seed_ids": []any{"a"}, "limit": 0},
		{"seed_ids": []any{"a"}, "max_bytes": 102401}, {"seed_ids": []any{"a"}, "mode": "nope"},
	} {
		_, err := h.tracePaths(context.Background(), args)
		require.ErrorIs(t, err, errInvalidParams)
	}
}
