package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCapResultWithLimit(t *testing.T) {
	in, err := json.Marshal(map[string]any{"known": false, "items": strs(1000, 40, "a")})
	require.NoError(t, err)
	for _, tc := range []struct{ requested, effective int }{{-1, maxResultBytes}, {1, 2048}, {2048, 2048}, {9500, 9500}, {maxResultBytes + 1, maxResultBytes}} {
		text, notice := capResultWithLimit(in, shapeWith("", "max_bytes", "source"), tc.requested)
		require.True(t, json.Valid([]byte(text)))
		require.LessOrEqual(t, len(text), tc.effective)
		if len(in) > tc.effective {
			require.NotEmpty(t, notice)
			require.NotContains(t, notice, "narrow the call with max_bytes")
			var out map[string]any
			require.NoError(t, json.Unmarshal([]byte(text), &out))
			require.Equal(t, false, out["known"])
			require.EqualValues(t, tc.effective, out["response_truncated"].(map[string]any)["max_bytes"])
		}
	}
}

func TestAssetContextSectionsAndLimit(t *testing.T) {
	h := newHandler()
	for _, v := range []any{nil, "2048", 2047, 102401, 2048.5} {
		resp := rpc(t, h, toolCall(t, "get_asset_context", map[string]any{"asset_id": "a1", "max_bytes": v}))
		require.NotNil(t, resp.Error, v)
		require.Equal(t, codeInvalidParams, resp.Error.Code)
		require.Contains(t, resp.Error.Message, "max_bytes")
	}
	for _, v := range []any{nil, "asset", []any{"asset", "bogus"}, []any{1}} {
		resp := rpc(t, h, toolCall(t, "get_asset_context", map[string]any{"asset_id": "a1", "sections": v}))
		require.NotNil(t, resp.Error, v)
		require.Equal(t, codeInvalidParams, resp.Error.Code)
	}
	out := map[string]any{"asset": "a", "fix_location": "f", "knowledge": "k", "blast_radius_known": false, "blast_radius_reason": "not measured", "reachable": []string{"x"}, "installed_in": "w"}
	filtered := filterAssetContext(out, map[string]bool{"knowledge": true})
	require.Equal(t, "a", filtered["asset"])
	require.Equal(t, "k", filtered["knowledge"])
	require.Equal(t, false, filtered["blast_radius_known"])
	require.Equal(t, "not measured", filtered["blast_radius_reason"])
	require.NotContains(t, filtered, "reachable")
	require.NotContains(t, filtered, "fix_location")
	require.NotContains(t, filtered, "installed_in")
}

func TestResultLimitRetainsHonestyOnOversizedNestedSections(t *testing.T) {
	for _, hugeHonesty := range []bool{false, true} {
		honesty := `{"paths_known":false}`
		if hugeHonesty {
			honesty = `{"warnings":"` + strings.Repeat("w", 4000) + `"}`
		}
		payload := []byte(`{"honesty":` + honesty + `,"scope":{"detail":"` + strings.Repeat("s", 5000) + `"}}`)
		out, notice := capResultWithLimit(payload, shapeWith("", "asset_ids"), 2048)
		require.True(t, json.Valid([]byte(out)))
		require.LessOrEqual(t, len(out), 2048)
		require.True(t, strings.HasPrefix(out, `{"honesty":`))
		require.NotEmpty(t, notice)
		var doc map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &doc))
		if hugeHonesty {
			require.Equal(t, false, doc["honesty"].(map[string]any)["known"])
		} else {
			require.Equal(t, false, doc["honesty"].(map[string]any)["paths_known"])
		}
	}
}

func TestPerCallLimitKeepsFence(t *testing.T) {
	h := newHandler()
	tl := h.tools["get_asset_context"]
	tl.handler = func(_ context.Context, _ map[string]any) (any, error) {
		return map[string]any{"known": false, "items": strs(300, 80, "i")}, nil
	}
	tl.defaultMaxBytes = 9500
	h.tools["get_asset_context"] = tl
	defaulted := rpc(t, h, toolCall(t, "get_asset_context", map[string]any{"asset_id": "a1"}))
	require.Nil(t, defaulted.Error)
	defaultDoc := unfence(t, resultText(t, defaulted))
	require.EqualValues(t, 9500, defaultDoc["response_truncated"].(map[string]any)["max_bytes"])
	resp := rpc(t, h, toolCall(t, "get_asset_context", map[string]any{"asset_id": "a1", "max_bytes": 2048}))
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	require.Contains(t, text, "<<<END UNTRUSTED>>>")
	require.Less(t, len(text), 2500)
	require.True(t, strings.Contains(text, `"response_truncated"`))
}
