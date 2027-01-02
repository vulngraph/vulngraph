package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

func TestEscapedFindingCheckRoundTrip(t *testing.T) {
	id := "github-app-key-untrusted-job:example"
	check := "github-app-key-untrusted-job"
	h, _ := findingsHandler(&memFindingRepo{rows: []finding.Finding{{ID: id, CheckID: check}}})
	got := callListFindings(t, viewerCtx(), h, map[string]any{"check_id": promptfence.Escape(check)})
	require.Equal(t, []string{promptfence.Escape(id)}, got.ids)
	result := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_finding_context", map[string]any{"finding_id": promptfence.Escape(id)})))
	require.Equal(t, promptfence.Escape(id), result["id"])
}

func TestEscapedLookupArgumentsReachHandlersUnescaped(t *testing.T) {
	h := everyToolHandler()
	for _, tc := range []struct{ tool, key string }{
		{"get_finding_context", "finding_id"}, {"list_findings", "check_id"},
		{"get_asset_context", "asset_id"}, {"investigate_resource", "identifier"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			tool := h.tools[tc.tool]
			tool.handler = func(_ context.Context, args map[string]any) (any, error) {
				require.Equal(t, "untrusted-resource", args[tc.key])
				return map[string]string{"ok": "yes"}, nil
			}
			h.tools[tc.tool] = tool
			response := rpcCtx(t, viewerCtx(), h, toolCall(t, tc.tool, map[string]any{tc.key: "untrusted_ESCAPED-resource"}))
			require.Nil(t, response.Error)
		})
	}
}

func TestEscapedLookupArgumentsAcrossTools(t *testing.T) {
	for _, tc := range []struct {
		tool string
		args map[string]any
		key  string
		want any
	}{
		{"get_finding_belief", map[string]any{"finding_id": "untrusted_ESCAPED-id"}, "finding_id", "untrusted-id"},
		{"list_findings", map[string]any{"cluster": "untrusted_ESCAPED-id"}, "cluster", "untrusted-id"},
		{"list_finding_clusters", map[string]any{"checks": []string{"untrusted_ESCAPED-check"}}, "checks", []any{"untrusted-check"}},
		{"list_decisions", map[string]any{"target_id": "untrusted_ESCAPED-id"}, "target_id", "untrusted-id"},
		{"propose_knowledge", map[string]any{"evidence": []any{map[string]any{"id": "untrusted_ESCAPED-id"}}}, "evidence", []any{map[string]any{"id": "untrusted-id"}}},
		{"get_alert_context", map[string]any{"identifiers": []string{"untrusted_ESCAPED-id"}}, "identifiers", []any{"untrusted-id"}},
		{"suppress_finding", map[string]any{"finding_id": "untrusted_ESCAPED-id", "reason": "test", "expires_in_days": 1}, "finding_id", "untrusted-id"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			h := everyToolHandler()
			tool := h.tools[tc.tool]
			tool.handler = func(_ context.Context, args map[string]any) (any, error) {
				require.Equal(t, tc.want, args[tc.key])
				return map[string]string{"ok": "yes"}, nil
			}
			h.tools[tc.tool] = tool
			response := rpcCtx(t, adminCtx(), h, toolCall(t, tc.tool, tc.args))
			require.Nil(t, response.Error)
		})
	}
}
