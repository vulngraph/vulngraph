package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

// requireToolError asserts the MCP shape of a tool that ran and failed: a
// successful JSON-RPC response whose result has isError set.
func requireToolError(t *testing.T, resp rpcResponse) {
	t.Helper()
	require.Nil(t, resp.Error, "a tool failure is a result, not a JSON-RPC error")
	result, ok := resp.Result.(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, result["isError"])
}

func toolErrorText(t *testing.T, resp rpcResponse) string {
	t.Helper()
	content := resp.Result.(map[string]any)["content"].([]any)
	require.Len(t, content, 1)
	block := content[0].(map[string]any)
	require.Equal(t, "text", block["type"])
	return block["text"].(string)
}

// A refusal keeps its JSON-RPC code (ADR 015); only a generic failure becomes
// an isError result, and its text never carries the internal error.
func TestToolsCall_RefusalsKeepTheirCodes(t *testing.T) {
	h := newHandler()
	h.tools["refuses"] = tool{Name: "refuses", handler: func(context.Context, map[string]any) (any, error) { return nil, errForbidden }}
	h.tools["needs_grant"] = tool{Name: "needs_grant", handler: func(context.Context, map[string]any) (any, error) { return nil, errGrantRequired }}
	h.tools["boom"] = tool{Name: "boom", handler: func(context.Context, map[string]any) (any, error) { return nil, errors.New("db password=hunter2") }}

	for _, name := range []string{"refuses", "needs_grant"} {
		resp := rpc(t, h, toolCall(t, name, nil))
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeForbidden, resp.Error.Code, name)
	}

	resp := rpc(t, h, toolCall(t, "boom", nil))
	requireToolError(t, resp)
	require.Equal(t, "tool execution failed", toolErrorText(t, resp))
}

func TestToolsCall_ResultCapKeepsTheFenceValid(t *testing.T) {
	for name, tc := range map[string]struct {
		data      string
		truncated bool
	}{
		"small result is untouched":        {"web", false},
		"huge result is cut and marked":    {strings.Repeat("x", 3*maxResultBytes), true},
		"huge multibyte cut stays utf8":    {strings.Repeat("é", 3*maxResultBytes), true},
		"huge result carrying a close tag": {strings.Repeat("x", 2*maxResultBytes) + promptfence.Close, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHandler()
			h.tools["big"] = tool{Name: "big", handler: func(context.Context, map[string]any) (any, error) {
				return map[string]string{"data": tc.data}, nil
			}}
			resp := rpc(t, h, toolCall(t, "big", nil))
			require.Nil(t, resp.Error)
			text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
			require.True(t, utf8.ValidString(text))
			require.True(t, strings.HasPrefix(text, promptfence.Open))
			require.True(t, strings.HasSuffix(text, promptfence.Close))
			require.Equal(t, 1, strings.Count(text, promptfence.Close), "data must not close the fence")
			require.Equal(t, tc.truncated, strings.Contains(text, "[truncated:"))
			if tc.truncated {
				require.Less(t, len(text), 2*maxResultBytes)
			}
		})
	}
}

func TestCapResult(t *testing.T) {
	for name, tc := range map[string]struct {
		in        string
		truncated bool
	}{
		"empty":        {"", false},
		"at the cap":   {strings.Repeat("a", maxResultBytes), false},
		"over the cap": {strings.Repeat("a", maxResultBytes+1), true},
		"split rune":   {strings.Repeat("a", maxResultBytes-1) + "é", true},
	} {
		t.Run(name, func(t *testing.T) {
			out := capResult(tc.in)
			require.True(t, utf8.ValidString(out))
			require.Equal(t, tc.truncated, strings.Contains(out, "[truncated:"))
			if !tc.truncated {
				require.Equal(t, tc.in, out)
			}
		})
	}
}
