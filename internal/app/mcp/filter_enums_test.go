package mcp

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A filter value nothing can carry is refused with the values that work:
// type=ec2 returning an empty page reads as "there are no EC2 instances".
func TestFilterEnums_RefuseUnknownValuesAndNameTheAllowed(t *testing.T) {
	h := listAssetsHandler(&fakeLister{})
	fh, _ := findingsHandler(testFindings())
	for _, tc := range []struct {
		h       *Handler
		tool    string
		args    map[string]any
		allowed string // one value the error must name
	}{
		{h, "list_assets", map[string]any{"type": "ec2"}, "ec2_instance"},
		{h, "list_assets", map[string]any{"provider": "amazon"}, "aws"},
		{h, "search_assets", map[string]any{"query": "web", "type": "alb"}, "load_balancer"},
		{h, "search_assets", map[string]any{"query": "web", "provider": "amazon"}, "unattributed"},
		{fh, "list_findings", map[string]any{"source": "cloud"}, "cspm"},
		{fh, "get_findings_summary", map[string]any{"source": "cloud"}, "aws_guardduty"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			resp := callTool(t, adminCtx(), tc.h, tc.tool, tc.args)
			requireRPCError(t, resp, codeInvalidParams)
			require.Contains(t, resp.Error.Message, tc.allowed)
		})
	}

	for _, tc := range []struct {
		h    *Handler
		tool string
		args map[string]any
	}{
		{h, "list_assets", map[string]any{"type": "ec2_instance", "provider": "aws"}},
		{h, "list_assets", map[string]any{"provider": "unattributed"}},
		{h, "list_assets", map[string]any{"type": "rds_cluster"}},
		{h, "search_assets", map[string]any{"query": "web", "type": "load_balancer", "provider": "okta"}},
		{fh, "list_findings", map[string]any{"source": "aws_guardduty"}},
		{fh, "list_findings", map[string]any{"source": "nuclei"}},
		{fh, "get_findings_summary", map[string]any{"source": "supply_chain"}},
	} {
		t.Run(tc.tool+" known", func(t *testing.T) {
			resp := callTool(t, adminCtx(), tc.h, tc.tool, tc.args)
			require.Nilf(t, resp.Error, "%v", resp.Error)
		})
	}
}

// get_agent_queue and list_my_proposals answer in the list envelope, never a
// bare array, and say when the read reached its limit.
func TestLimitedList_IsTheListEnvelope(t *testing.T) {
	rows := []map[string]any{{"id": "a"}, {"id": "b"}}
	got := limitedList(rows, 2)
	require.Equal(t, rows, got["items"])
	require.Equal(t, 2, got["returned"])
	require.Equal(t, true, got["truncated"], "a read that reached its limit may hold more")
	require.Equal(t, false, limitedList(rows, 5)["truncated"])
	require.Equal(t, false, limitedList(rows, 0)["truncated"], "no limit is the server's cap")
}
