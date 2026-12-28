package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/correctness"
)

// fakeCorrectness records what reached the service and answers err.
type fakeCorrectness struct {
	calls []string
	err   error
	pin   correctness.NewTruthCase
	ids   []string
	limit int
}

func (f *fakeCorrectness) Report(_ context.Context, in correctness.NewReport) (correctness.Report, error) {
	f.calls = append(f.calls, "report")
	return correctness.Report{ID: "r1", SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Status: correctness.StatusReported}, f.err
}

func (f *fakeCorrectness) Get(context.Context, string) (correctness.Report, *correctness.TruthCase, error) {
	f.calls = append(f.calls, "get")
	return correctness.Report{ID: "r1"}, &correctness.TruthCase{ID: "c1", State: correctness.CasePending}, f.err
}

func (f *fakeCorrectness) List(context.Context, correctness.ReportFilter) ([]correctness.Report, bool, error) {
	f.calls = append(f.calls, "list")
	return []correctness.Report{{ID: "r1"}}, true, f.err
}

func (f *fakeCorrectness) Move(context.Context, string, string, string, string) (correctness.Report, error) {
	f.calls = append(f.calls, "move")
	return correctness.Report{ID: "r1"}, f.err
}

func (f *fakeCorrectness) Pin(_ context.Context, in correctness.NewTruthCase) (correctness.TruthCase, error) {
	f.calls = append(f.calls, "pin")
	f.pin = in
	return correctness.TruthCase{ID: "c1"}, f.err
}

func (f *fakeCorrectness) Cases(context.Context, correctness.CaseFilter) ([]correctness.TruthCase, bool, error) {
	f.calls = append(f.calls, "cases")
	return nil, false, f.err
}

func (f *fakeCorrectness) Unpin(context.Context, string) error {
	f.calls = append(f.calls, "unpin")
	return f.err
}

func (f *fakeCorrectness) RecheckNow(_ context.Context, ids []string, limit int) (correctness.RecheckResult, error) {
	f.calls = append(f.calls, "recheck")
	f.ids, f.limit = ids, limit
	return correctness.RecheckResult{Outcomes: []correctness.Outcome{{CaseID: "c1", Result: correctness.ResultUnknown}}, TotalCases: 2, Truncated: true}, f.err
}

func correctnessHandler(f *fakeCorrectness) *Handler { return newHandler().WithCorrectness(f) }

// The lifecycle and pin tools check the admin role themselves: a viewer or
// analyst never reaches the service.
func TestCorrectnessWrites_AdminOnly(t *testing.T) {
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{toolUpdateCorrectness, map[string]any{"report_id": "r1", "status": "confirmed"}},
		{toolPinTruthCase, map[string]any{"report_id": "r1", "probe": "asset_present", "field": "present", "predicate": "equals", "expected": true}},
		{toolUnpinTruthCase, map[string]any{"case_id": "c1"}},
	} {
		for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "analyst": analystCtx(), "unauthenticated": context.Background()} {
			t.Run(tc.tool+"/"+name, func(t *testing.T) {
				f := &fakeCorrectness{}
				resp := callTool(t, ctx, correctnessHandler(f), tc.tool, tc.args)
				requireRPCError(t, resp, codeForbidden)
				assert.Empty(t, f.calls, "the service is not reached")
			})
		}
		f := &fakeCorrectness{}
		require.Nil(t, callTool(t, adminCtx(), correctnessHandler(f), tc.tool, tc.args).Error)
		assert.Len(t, f.calls, 1)
	}
}

func TestReportIncorrect_AnySignedInRole(t *testing.T) {
	f := &fakeCorrectness{}
	out := decodeFenced(t, callTool(t, viewerCtx(), correctnessHandler(f), toolReportIncorrect, map[string]any{
		"subject_kind": "asset", "subject_id": "lb-1", "claim": "unreachable", "expected": "DNS points at it",
		"links": []any{"https://example.com/x"},
	}))
	assert.Equal(t, "reported", out["status"])
	assert.Equal(t, []string{"report"}, f.calls)
}

// Arguments the tools refuse before or at the service, each with the code a
// client can act on.
func TestCorrectnessTools_RefuseBadArguments(t *testing.T) {
	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
		err  error
		code int
	}{
		{"missing claim", toolReportIncorrect, map[string]any{"subject_kind": "asset", "subject_id": "a", "expected": "e"},
			fmt.Errorf("Report: %w: claim is required", correctness.ErrInvalid), codeInvalidParams},
		{"unknown argument", toolReportIncorrect, map[string]any{"subject_kind": "asset", "subject_id": "a", "claim": "c", "expected": "e", "severity": "high"},
			nil, codeInvalidParams},
		{"a numeric subject_id", toolReportIncorrect, map[string]any{"subject_kind": "asset", "subject_id": 5, "claim": "c", "expected": "e"},
			nil, codeInvalidParams},
		{"rate limited", toolReportIncorrect, map[string]any{"subject_kind": "asset", "subject_id": "a", "claim": "c", "expected": "e"},
			fmt.Errorf("Report: %w: retry in 5s", correctness.ErrRateLimited), codeRateLimited},
		{"a string limit", toolListCorrectness, map[string]any{"limit": "ten"}, nil, codeInvalidParams},
		{"an empty subject_id filter", toolListCorrectness, map[string]any{"subject_id": ""}, nil, codeInvalidParams},
		{"a bad status filter", toolListCorrectness, map[string]any{"statuses": []any{"open"}},
			fmt.Errorf("List: %w: status must be among reported", correctness.ErrInvalid), codeInvalidParams},
		{"a report not found", toolGetCorrectness, map[string]any{"report_id": "nope"},
			fmt.Errorf("Get: %w", correctness.ErrNotFound), codeInvalidParams},
		{"an unknown probe", toolPinTruthCase, map[string]any{"report_id": "r1", "probe": "run_sql", "field": "x", "predicate": "equals", "expected": "x"},
			fmt.Errorf("Pin: %w: probe must be one of asset_present", correctness.ErrInvalid), codeInvalidParams},
		{"an unconfirmed report", toolPinTruthCase, map[string]any{"report_id": "r1", "probe": "asset_present", "field": "present", "predicate": "equals", "expected": true},
			fmt.Errorf("Pin: %w: only a confirmed report is pinned", correctness.ErrWrongState), codeInvalidParams},
		{"passing by hand", toolUpdateCorrectness, map[string]any{"report_id": "r1", "status": "passing"},
			fmt.Errorf("Move: %w: cannot be moved to passing by hand", correctness.ErrWrongState), codeInvalidParams},
		{"a string recheck limit", toolRecheckTruthCases, map[string]any{"limit": "all"}, nil, codeInvalidParams},
		// A limit outside the documented range was clamped silently.
		{"a zero list limit", toolListCorrectness, map[string]any{"limit": 0}, nil, codeInvalidParams},
		{"a list limit over the max", toolListCorrectness, map[string]any{"limit": correctness.MaxListLimit + 1}, nil, codeInvalidParams},
		{"a negative cases limit", toolListTruthCases, map[string]any{"limit": -1}, nil, codeInvalidParams},
		{"a cases limit over the max", toolListTruthCases, map[string]any{"limit": correctness.MaxListLimit + 1}, nil, codeInvalidParams},
		{"a zero recheck limit", toolRecheckTruthCases, map[string]any{"limit": 0}, nil, codeInvalidParams},
		{"a recheck limit over the max", toolRecheckTruthCases, map[string]any{"limit": correctness.MaxRecheckNow + 1}, nil, codeInvalidParams},
		// A fractional limit was truncated to a page nobody asked for.
		{"a fractional list limit", toolListCorrectness, map[string]any{"limit": 2.5}, nil, codeInvalidParams},
		{"a fractional cases limit", toolListTruthCases, map[string]any{"limit": 3.7}, nil, codeInvalidParams},
		{"a fractional recheck limit", toolRecheckTruthCases, map[string]any{"limit": 1.5}, nil, codeInvalidParams},
		{"a missing report_id", toolGetCorrectness, map[string]any{}, nil, codeInvalidParams},
		{"recheck rate limited", toolRecheckTruthCases, map[string]any{},
			fmt.Errorf("RecheckNow: %w: retry in 30s", correctness.ErrRateLimited), codeRateLimited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := callTool(t, adminCtx(), correctnessHandler(&fakeCorrectness{err: tc.err}), tc.tool, tc.args)
			requireRPCError(t, resp, tc.code)
			assert.NotContains(t, resp.Error.Message, "correctness: ", "the reason is kept, the package prefix dropped")
		})
	}
}

func TestPinTruthCase_PassesTheTypedExpectedValue(t *testing.T) {
	f := &fakeCorrectness{}
	require.Nil(t, callTool(t, adminCtx(), correctnessHandler(f), toolPinTruthCase, map[string]any{
		"report_id": "r1", "probe": "asset_blast_radius", "field": "blast_radius", "predicate": "at_least", "expected": 3,
	}).Error)
	assert.Equal(t, float64(3), f.pin.Expected, "a JSON number reaches the service as a number")

	f = &fakeCorrectness{}
	require.Nil(t, callTool(t, adminCtx(), correctnessHandler(f), toolPinTruthCase, map[string]any{
		"report_id": "r1", "probe": "asset_blast_radius", "field": "blast_radius", "predicate": "is_unknown",
	}).Error)
	assert.Nil(t, f.pin.Expected)
}

func TestRecheckTruthCases_IsARead(t *testing.T) {
	f := &fakeCorrectness{}
	out := decodeFenced(t, callTool(t, viewerCtx(), correctnessHandler(f), toolRecheckTruthCases, map[string]any{"case_ids": []any{"c1"}, "limit": 5}))
	assert.Equal(t, []string{"c1"}, f.ids)
	assert.Equal(t, 5, f.limit)
	assert.EqualValues(t, 1, out["unknown"])
	assert.EqualValues(t, 0, out["pass"], "unknown is never counted as a pass")
	assert.EqualValues(t, 2, out["total_cases"])
	assert.Equal(t, true, out["truncated"])
	assert.Equal(t, annRead, correctnessHandler(f).tools[toolRecheckTruthCases].Annotations)
}

// A credential limited to some accounts cannot call the correctness tools:
// a report names resources in any account.
func TestCorrectnessTools_NotAccountScoped(t *testing.T) {
	for _, name := range []string{toolReportIncorrect, toolListCorrectness, toolGetCorrectness, toolUpdateCorrectness,
		toolPinTruthCase, toolRecheckTruthCases, toolListTruthCases, toolUnpinTruthCase} {
		assert.Falsef(t, accountScopedTools[name], "%s must not be open to an account-limited credential", name)
	}
}

func TestListCorrectnessReports_IsTheListEnvelope(t *testing.T) {
	out := decodeFenced(t, callTool(t, viewerCtx(), correctnessHandler(&fakeCorrectness{}), toolListCorrectness, map[string]any{}))
	assert.EqualValues(t, 1, out["returned"])
	assert.Equal(t, true, out["truncated"])
	assert.Len(t, out["items"], 1)
}
