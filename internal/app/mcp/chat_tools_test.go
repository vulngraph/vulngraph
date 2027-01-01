package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func TestChatReadToolsEnforcesAllowlistAndScope(t *testing.T) {
	h := newHandler()
	for _, name := range chatReadTools {
		h.register(tool{Name: name, Annotations: annRead, InputSchema: objSchema(nil), handler: func(context.Context, map[string]any) (any, error) {
			return map[string]any{"ok": true}, nil
		}})
	}
	require.Len(t, h.ChatReadTools(viewerCtx()), 5)
	for _, name := range chatReadTools {
		out, _, failed := h.ChatRead(viewerCtx(), name, json.RawMessage(`{}`))
		require.False(t, failed, name)
		require.JSONEq(t, `{"ok":true}`, out)
	}
	_, _, failed := h.ChatRead(viewerCtx(), "execute_action", json.RawMessage(`{}`))
	require.True(t, failed)
	entry := h.tools["get_review_queue"]
	entry.Annotations = annWrite
	h.tools["get_review_queue"] = entry
	_, _, failed = h.ChatRead(viewerCtx(), "get_review_queue", json.RawMessage(`{}`))
	require.True(t, failed, "a tool reclassified as a write must not be offered")
	entry.Annotations = annRead
	h.tools["get_review_queue"] = entry
	scope, ok := estatescope.New([]string{"account-a"})
	require.True(t, ok)
	ctx := estatescope.With(viewerCtx(), scope)
	for _, name := range []string{"get_review_queue", "get_finding_belief", "list_notes"} {
		_, _, failed = h.ChatRead(ctx, name, json.RawMessage(`{}`))
		require.True(t, failed, name)
	}
	require.Len(t, h.ChatReadTools(ctx), 2)
}

func TestChatReadDriftFiltersAccounts(t *testing.T) {
	f := &fakeDrift{read: asset.DriftRead{Events: []asset.DriftEvent{
		{AssetID: "visible", AccountID: "account-a"},
		{AssetID: "hidden", AccountID: "account-b"},
	}}}
	h := newHandler().WithDriftEvents(f)
	scope, ok := estatescope.New([]string{"account-a"})
	require.True(t, ok)
	out, _, failed := h.ChatRead(estatescope.With(viewerCtx(), scope), "list_drift_events", json.RawMessage(`{}`))
	require.False(t, failed)
	require.Contains(t, out, "visible")
	require.NotContains(t, out, "hidden")
}

func TestChatReadInputAndErrors(t *testing.T) {
	h := newHandler()
	h.register(tool{Name: "get_review_queue", Annotations: annRead, InputSchema: objSchema(nil), handler: func(_ context.Context, args map[string]any) (any, error) {
		require.NotNil(t, args)
		return map[string]any{"ok": true}, nil
	}})
	for _, input := range []string{"", "  \n", "null", "{}"} {
		result, notice, failed := h.ChatRead(viewerCtx(), "get_review_queue", json.RawMessage(input))
		require.False(t, failed, input)
		require.Empty(t, notice)
		require.JSONEq(t, `{"ok":true}`, result)
	}
	for _, input := range []string{"[]", "bad", `"string"`} {
		_, _, failed := h.ChatRead(viewerCtx(), "get_review_queue", json.RawMessage(input))
		require.True(t, failed, input)
	}
	entry := h.tools["get_review_queue"]
	entry.handler = func(context.Context, map[string]any) (any, error) {
		return nil, fmt.Errorf("%w: choose a valid filter", errInvalidParams)
	}
	h.tools[entry.Name] = entry
	result, _, failed := h.ChatRead(viewerCtx(), entry.Name, nil)
	require.True(t, failed)
	require.Contains(t, result, "choose a valid filter")
	entry.handler = func(context.Context, map[string]any) (any, error) { return nil, errors.New("private storage detail") }
	h.tools[entry.Name] = entry
	result, _, failed = h.ChatRead(viewerCtx(), entry.Name, nil)
	require.True(t, failed)
	require.Equal(t, "tool execution failed", result)
}

func TestChatReadCappedResultSeparatesNotice(t *testing.T) {
	h := newHandler()
	h.register(tool{Name: "list_drift_events", Annotations: annRead, InputSchema: objSchema(nil), handler: func(context.Context, map[string]any) (any, error) {
		return map[string]any{"events": []string{strings.Repeat("x", 60000), strings.Repeat("y", 60000)}}, nil
	}})
	payload, notice, failed := h.ChatRead(viewerCtx(), "list_drift_events", nil)
	require.False(t, failed)
	require.True(t, json.Valid([]byte(payload)))
	require.Contains(t, notice, "[truncated:")
	require.NotContains(t, payload, notice)
}
