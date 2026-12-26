package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/costdata"
)

type fakeCostSecurity struct {
	rep costdata.SecurityReport
	err error
}

func (f fakeCostSecurity) SecurityAnomalies(context.Context) (costdata.SecurityReport, error) {
	return f.rep, f.err
}

// The tool is the REST body, so the page and an agent see the same status.
func TestGetCostSecurityAnomalies_MatchesREST(t *testing.T) {
	day := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	rep := costdata.SecurityReport{
		Status: costdata.SecurityPartial, Reason: "some connectors or accounts could not be judged; see connectors and accounts",
		Thresholds: costdata.DefaultSecurityThresholds(), AccountsEvaluated: 1, OrgRegions: []string{"us-east-1"},
		Connectors: []costdata.SecurityConnectorStatus{
			{ConnectorID: "c1", Name: "org", Status: costdata.SecurityEvaluated, WindowStart: day.AddDate(0, 0, -29), WindowEnd: day},
			{ConnectorID: "c2", Name: "member", Status: costdata.SecurityNotEnabled, Reason: "not enabled: missing permission ce:GetCostAndUsage"},
		},
		Anomalies: []costdata.SecurityAnomaly{{
			Rule: costdata.RuleBedrockNoBaseline, Threat: costdata.ThreatLLMjacking, Family: costdata.UsageFamilyBedrock,
			AccountID: "111111111111", Region: "us-west-2", RegionKnown: true, UsageTypes: []string{"USW2-MP:USW2_InputTokenCount-Units"},
			Reason: "new Bedrock spend", AmountUSD: 400, BaselineDays: 28, ObservedDate: day, EvalStart: day.AddDate(0, 0, -1), EvalEnd: day, Provisional: true,
		}},
	}
	h := newHandler().WithCostSecurityAnomalies(fakeCostSecurity{rep: rep})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_security_anomalies", nil))
	rest := costdata.NewSecurityHandler(fakeCostSecurity{rep: rep})
	require.Equal(t, restBody(t, rest.SecurityAnomalies, "/api/cost/security-anomalies"), any(got))

	a := got["anomalies"].([]any)[0].(map[string]any)
	require.NotContains(t, a, "baseline_usd", "no baseline is not a $0 mean")
	require.Equal(t, false, a["baseline_known"])
	require.Equal(t, costdata.SecurityFindingSource, got["finding_source"])
	require.Equal(t, "partial", got["status"])
}

func TestGetCostSecurityAnomalies_FailureIsAnError(t *testing.T) {
	h := newHandler().WithCostSecurityAnomalies(fakeCostSecurity{err: errors.New("pg down")})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_cost_security_anomalies", nil))
}

// Spend per account spans every account, so an account-limited credential
// is refused the tool, as it is get_cost_summary.
func TestGetCostSecurityAnomalies_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithCostSecurityAnomalies(fakeCostSecurity{})
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_cost_security_anomalies", nil)
}
