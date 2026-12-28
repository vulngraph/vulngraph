package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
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

// limitWork records the limit the agent tools pass on. Any other method is
// never called by these tests.
type limitWork struct {
	AgentWork
	limit int
}

func (w *limitWork) List(_ context.Context, f agentwork.ProposalFilter, _ bool) (agentwork.ProposalPage, error) {
	w.limit = f.Limit
	return agentwork.ProposalPage{}, nil
}

func (w *limitWork) Queue(_ context.Context, _ []string, limit int) ([]agentwork.WorkItem, bool, error) {
	w.limit = limit
	return nil, false, nil
}

// get_agent_queue and list_my_proposals clamped a limit outside their
// documented 1-200 to 200 and answered; they refuse it, as list_assets does.
func TestAgentListTools_RefuseOutOfRangeLimits(t *testing.T) {
	for _, tool := range []string{"get_agent_queue", "list_my_proposals"} {
		for _, limit := range []any{0, -1, agentwork.MaxListLimit + 1, "ten"} {
			w := &limitWork{limit: -99}
			h := newHandler().WithAgentWork(w, nil)
			requireRPCError(t, callTool(t, viewerCtx(), h, tool, map[string]any{"limit": limit}), codeInvalidParams)
			require.Equal(t, -99, w.limit, "%s limit %v never reaches the service", tool, limit)
		}
		for _, tc := range []struct {
			args map[string]any
			want int
		}{{map[string]any{}, agentwork.MaxListLimit}, {map[string]any{"limit": 1}, 1}, {map[string]any{"limit": agentwork.MaxListLimit}, agentwork.MaxListLimit}} {
			w := &limitWork{}
			h := newHandler().WithAgentWork(w, nil)
			require.Nil(t, callTool(t, viewerCtx(), h, tool, tc.args).Error, "%s %v", tool, tc.args)
			require.Equal(t, tc.want, w.limit, "%s %v", tool, tc.args)
		}
	}
}

// get_agent_queue and list_my_proposals answer in the list envelope, never a
// bare array, and say when the read reached its limit.
func TestLimitedList_IsTheListEnvelope(t *testing.T) {
	rows := []map[string]any{{"id": "a"}}
	got := limitedList(rows, true)
	require.Equal(t, rows, got["items"])
	require.Equal(t, 1, got["returned"])
	require.Equal(t, true, got["truncated"], "a read that reached its limit may hold more, however few the scope filter kept")
	require.Equal(t, false, limitedList(rows, false)["truncated"])
}
