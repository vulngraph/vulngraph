package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// scopedAssets records the filters it was asked for and serves one asset
// per account.
type scopedAssets struct {
	fakeAssets
	got *asset.Filter
}

func (s scopedAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if id == "missing" {
		return asset.Asset{}, fmt.Errorf("GetInventory: %w", asset.ErrNotFound)
	}
	return asset.Asset{ID: id, AccountID: map[string]string{"in-111": "111", "in-222": "222"}[id]}, nil
}

func (s scopedAssets) List(_ context.Context, f asset.Filter) ([]asset.Asset, error) {
	*s.got = f
	return nil, nil
}

type scopedFindings struct{ got *finding.Filter }

func (scopedFindings) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (s scopedFindings) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	*s.got = f
	return nil, nil
}

// limitedCtx is a viewer key with the given limits, with the account scope
// RequireAuth would attach.
func limitedCtx(l auth.CredentialLimits) context.Context {
	ctx := auth.ContextWithAPIKey(viewerCtx(), auth.APIKeyRecord{ID: "k1", UserID: "u2", Scope: "read", Limits: l})
	if l.Accounts != nil {
		s, _ := estatescope.New(l.Accounts)
		ctx = estatescope.With(ctx, s)
	}
	return ctx
}

func listedTools(t *testing.T, ctx context.Context, h *Handler) []string {
	t.Helper()
	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Nil(t, resp.Error)
	return toolNames(resp)
}

// A tool-limited credential sees and calls only its tools.
func TestToolLimitedCredential(t *testing.T) {
	h := newHandler()
	ctx := limitedCtx(auth.CredentialLimits{Tools: []string{"list_findings", "search_assets"}})
	assert.ElementsMatch(t, []string{"list_findings", "search_assets"}, listedTools(t, ctx, h))

	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_compliance","arguments":{}}}`)
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeForbidden, resp.Error.Code)
	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`)
	assert.Nil(t, resp.Error)

	assert.Greater(t, len(listedTools(t, viewerCtx(), h)), 2, "a session is not limited")
}

// An account-limited credential sees only the tools that honour the limit,
// and each of them reads only the credential's accounts.
func TestAccountLimitedCredential(t *testing.T) {
	var af asset.Filter
	var ff finding.Filter
	h := NewHandler(scopedAssets{got: &af}, scopedFindings{got: &ff}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})

	for _, name := range listedTools(t, ctx, h) {
		assert.True(t, accountScopedTools[name], "%s is listed to an account-limited credential", name)
	}
	for _, name := range []string{"get_compliance", "get_finding_context", "graph_query", "suppress_finding"} {
		resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`)
		require.NotNil(t, resp.Error, name)
		assert.Equal(t, codeForbidden, resp.Error.Code, name)
	}

	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_assets","arguments":{"query":"web"}}}`)
	require.Nil(t, resp.Error)
	assert.Equal(t, []string{"111"}, af.AccountIn)
	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`)
	require.Nil(t, resp.Error)
	assert.Equal(t, []string{"111"}, ff.ResourceAccountIn)

	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"in-222"}}}`)
	require.NotNil(t, resp.Error, "an asset of another account reads as absent")
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
	other := resp.Error
	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"missing"}}}`)
	require.NotNil(t, resp.Error)
	assert.Equal(t, other.Code, resp.Error.Code, "absent and another account's read the same")
	assert.Equal(t, strings.Replace(other.Message, "in-222", "missing", 1), resp.Error.Message)
	resp = rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"in-111"}}}`)
	require.Nil(t, resp.Error)
	assert.Contains(t, resultText(t, resp), `"blast_radius_known":false`, "the cross-account walk is not run")

	// Unlimited callers keep their filters empty.
	resp = rpcCtx(t, viewerCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`)
	require.Nil(t, resp.Error)
	assert.Nil(t, ff.ResourceAccountIn)
}

// A scope of no accounts is refused outright: as a filter it would read as
// no filter at all.
func TestEmptyAccountScopeIsRefused(t *testing.T) {
	h := newHandler()
	ctx := estatescope.With(viewerCtx(), estatescope.Scope{})
	assert.Empty(t, listedTools(t, ctx, h))
	resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_assets","arguments":{"query":"x"}}}`)
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeForbidden, resp.Error.Code)
}

// Every name in accountScopedTools is a tool some handler registers, so the
// list cannot drift to names that open nothing or hide a rename.
func TestAccountScopedToolsAreRegistered(t *testing.T) {
	registered := map[string]bool{}
	for _, n := range registeredToolNames(t) {
		registered[n] = true
	}
	for name := range accountScopedTools {
		assert.True(t, registered[name], "%s is in accountScopedTools but no tool has that name", name)
	}
}

func resultText(t *testing.T, resp rpcResponse) string {
	t.Helper()
	content, ok := resp.Result.(map[string]any)["content"].([]any)
	require.True(t, ok)
	text, ok := content[0].(map[string]any)["text"].(string)
	require.True(t, ok)
	return text
}
