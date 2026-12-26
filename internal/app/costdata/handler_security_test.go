package costdata

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeSecurityReader struct {
	rep SecurityReport
	err error
}

func (f fakeSecurityReader) SecurityAnomalies(context.Context) (SecurityReport, error) {
	return f.rep, f.err
}

func getSecurity(t *testing.T, r SecurityReader) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	NewSecurityHandler(r).SecurityAnomalies(rec, httptest.NewRequest(http.MethodGet, "/api/cost/security-anomalies", nil))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return rec, body
}

func TestSecurityHandler_UnknownIsNotClean(t *testing.T) {
	rep := DetectSecurityAnomalies(SecurityInput{
		Now: secNow, Run: RunState{Known: true, Enabled: true},
		Connectors: []ConnectorRef{{ID: "c1", Name: "org"}},
	}, DefaultSecurityThresholds())
	rec, body := getSecurity(t, fakeSecurityReader{rep: rep})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, SecurityUnknown, body["status"])
	require.Equal(t, []any{}, body["anomalies"])
	conn := body["connectors"].([]any)[0].(map[string]any)
	require.Equal(t, "usage by usage type not collected yet", conn["reason"])
	require.Equal(t, SecurityFindingSource, body["finding_source"])
	require.Equal(t, RequiredIAMPermission, body["required_iam_permission"])
	require.Len(t, body["not_covered"], 1)
}

func TestSecurityHandler_BaselineAbsentWhenUnknown(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 10, 1, "2026-11-27", "2026-12-24"),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 100, 1, "2026-12-26", "2026-12-26"),
		daily("c1", acctA, UsageFamilyBedrock, "USW2-x", 100, 1, "2026-12-26", "2026-12-26")))
	_, body := getSecurity(t, fakeSecurityReader{rep: DetectSecurityAnomalies(in, DefaultSecurityThresholds())})
	byRule := map[string]map[string]any{}
	for _, a := range body["anomalies"].([]any) {
		row := a.(map[string]any)
		byRule[row["rule"].(string)] = row
	}
	require.InDelta(t, 10, byRule[RuleBedrockSpike]["baseline_usd"], 1e-9)
	require.NotContains(t, byRule[RuleBedrockNoBaseline], "baseline_usd")
	require.Equal(t, "2026-12-26", byRule[RuleBedrockNoBaseline]["observed_date"])
}

func TestSecurityHandler_Errors(t *testing.T) {
	rec, _ := getSecurity(t, fakeSecurityReader{err: ErrSecurityUnavailable})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	rec, _ = getSecurity(t, fakeSecurityReader{err: errors.New("pg down")})
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}
