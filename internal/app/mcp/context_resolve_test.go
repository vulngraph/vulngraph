package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphquery"
)

type contextAssets struct {
	fakeAssets
	rows []asset.Asset
}

func (f contextAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	for _, a := range f.rows {
		if a.ID == id {
			return a, nil
		}
	}
	return asset.Asset{}, asset.ErrNotFound
}
func (f contextAssets) List(_ context.Context, _ asset.Filter) ([]asset.Asset, error) {
	return f.rows, nil
}

type contextCypher struct {
	queries []string
	rows    []explore.Node
}

func (f *contextCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	f.queries = append(f.queries, q)
	n := len(f.rows)
	return explore.Result{Nodes: f.rows, ResultRows: &n}, nil
}

func TestCypherLiteralEscapesOrRefuses(t *testing.T) {
	v, err := cypherLiteral(`x\' RETURN n DELETE n //`)
	require.NoError(t, err)
	require.Equal(t, `'x\\\' RETURN n DELETE n //'`, v)
	require.True(t, graphquery.IsReadOnly("MATCH (n:Asset) WHERE n.id = "+v+" RETURN n"))
	for _, s := range []string{"a\x00b", "a\nb", string([]byte{0xff})} {
		_, err = cypherLiteral(s)
		require.Error(t, err)
	}
}

func TestContextResolveIntersectsAndScopes(t *testing.T) {
	rows := []asset.Asset{
		{ID: "one", Name: "svc", AccountID: "111", Tags: map[string]string{"env": "prod", "service": "API", "team": "blue"}},
		{ID: "two", Name: "svc", AccountID: "111", Tags: map[string]string{"env": "dev", "service": "api", "team": "blue"}},
		{ID: "other", Name: "svc", AccountID: "222", Tags: map[string]string{"env": "prod", "service": "api", "team": "blue"}},
	}
	h := &Handler{assets: contextAssets{rows: rows}}
	ctx := context.Background()
	r, err := h.resolveContextScope(ctx, contextScope{AssetIDs: []string{"one", "two", "other"}, AccountID: "111", Environment: "prod", Service: "api", Tag: "team=blue"}, 15)
	require.NoError(t, err)
	require.Len(t, r.Assets, 1)
	require.Equal(t, "one", r.Assets[0].ID)
	require.Contains(t, r.ResolvedBy, "service_tag_match")
	sc, _ := estatescope.New([]string{"111"})
	ctx = estatescope.With(ctx, sc)
	r, err = h.resolveContextScope(ctx, contextScope{AssetIDs: []string{"one", "other"}, Environment: "prod"}, 15)
	require.NoError(t, err)
	require.Len(t, r.Assets, 1)
	require.Equal(t, "one", r.Assets[0].ID)
	_, err = h.resolveContextScope(ctx, contextScope{Service: "api"}, 15)
	require.ErrorIs(t, err, errInvalidParams)
}

func TestContextResolveRepoQueriesUseSafeLiterals(t *testing.T) {
	c := &contextCypher{rows: []explore.Node{{ID: "a", AccountID: "111"}}}
	h := &Handler{assets: contextAssets{rows: []asset.Asset{{ID: "a", AccountID: "111"}, {ID: "b", AccountID: "111"}}}, cypher: c}
	r, err := h.resolveContextScope(context.Background(), contextScope{Repo: `org/te'st`, AssetIDs: []string{"a", "b"}}, 10)
	require.NoError(t, err)
	require.Len(t, r.Assets, 1)
	require.Equal(t, "a", r.Assets[0].ID)
	require.Len(t, c.queries, 7)
	for _, q := range c.queries {
		require.Contains(t, q, `'org/te\'st'`)
		require.True(t, graphquery.IsReadOnly(q))
		require.False(t, strings.Contains(q, `'org/te'st'`))
	}
}

func TestContextResolveMissingDependencyAndBounds(t *testing.T) {
	h := &Handler{assets: contextAssets{rows: []asset.Asset{{ID: "a"}, {ID: "b"}}}}
	r, err := h.resolveContextScope(context.Background(), contextScope{Repo: "org/repo"}, 10)
	require.NoError(t, err)
	require.False(t, r.Known)
	require.Empty(t, r.Assets)
	r, err = h.resolveContextScope(context.Background(), contextScope{AssetIDs: []string{"a", "b"}}, 1)
	require.NoError(t, err)
	require.True(t, r.Truncated)
	require.Len(t, r.Assets, 1)
}
