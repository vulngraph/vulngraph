package correctness

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanMove(t *testing.T) {
	allowed := map[[2]string]bool{
		{StatusReported, StatusVerifying}:             true,
		{StatusReported, StatusConfirmed}:             true,
		{StatusReported, StatusRefuted}:               true,
		{StatusVerifying, StatusConfirmed}:            true,
		{StatusVerifying, StatusRefuted}:              true,
		{StatusConfirmed, StatusFixProposed}:          true,
		{StatusConfirmed, StatusFixedPendingDeploy}:   true,
		{StatusConfirmed, StatusRefuted}:              true,
		{StatusFixProposed, StatusFixedPendingDeploy}: true,
		{StatusFixProposed, StatusConfirmed}:          true,
		{StatusFixedPendingDeploy, StatusConfirmed}:   true,
		{StatusRefuted, StatusVerifying}:              true,
	}
	for _, from := range ReportStatuses {
		for _, to := range append(ReportStatuses, "deleted") {
			assert.Equalf(t, allowed[[2]string{from, to}], CanMove(from, to), "%s -> %s", from, to)
		}
	}
	for _, from := range ReportStatuses {
		assert.Falsef(t, CanMove(from, StatusPassing), "passing is earned by a pass, never set by hand (from %s)", from)
	}
}

func TestNextAfterRun(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		caseState, report, run string
		wantCase, wantReport   string
		wantRegressed          bool
	}{
		{"a first pass makes both passing", CasePending, StatusFixedPendingDeploy, ResultPass, CasePassing, StatusPassing, false},
		{"a pass on a confirmed report", CasePending, StatusConfirmed, ResultPass, CasePassing, StatusPassing, false},
		{"a pass on a fix_proposed report", CasePending, StatusFixProposed, ResultPass, CasePassing, StatusPassing, false},
		{"a pass keeps passing", CasePassing, StatusPassing, ResultPass, CasePassing, StatusPassing, false},
		{"a fail before any pass changes nothing", CasePending, StatusFixedPendingDeploy, ResultFail, CasePending, StatusFixedPendingDeploy, false},
		{"a fail after a pass regresses", CasePassing, StatusPassing, ResultFail, CaseRegressed, StatusConfirmed, true},
		{"a fail on a regressed case is not a new regression", CaseRegressed, StatusConfirmed, ResultFail, CaseRegressed, StatusConfirmed, false},
		{"a pass after a regression passes again", CaseRegressed, StatusConfirmed, ResultPass, CasePassing, StatusPassing, false},
		{"unknown never passes a pending case", CasePending, StatusFixedPendingDeploy, ResultUnknown, CasePending, StatusFixedPendingDeploy, false},
		{"unknown never regresses a passing case", CasePassing, StatusPassing, ResultUnknown, CasePassing, StatusPassing, false},
		{"unknown leaves a regressed case", CaseRegressed, StatusConfirmed, ResultUnknown, CaseRegressed, StatusConfirmed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotCase, gotReport, regressed := NextAfterRun(tc.caseState, tc.report, tc.run)
			assert.Equal(t, tc.wantCase, gotCase)
			assert.Equal(t, tc.wantReport, gotReport)
			assert.Equal(t, tc.wantRegressed, regressed)
		})
	}
}

func TestAppendRun_KeepsTheNewest(t *testing.T) {
	var h []Run
	base := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	for i := range MaxHistory + 5 {
		h = AppendRun(h, Run{At: base.Add(time.Duration(i) * time.Minute), Result: ResultPass})
	}
	require.Len(t, h, MaxHistory)
	assert.Equal(t, base.Add(time.Duration(MaxHistory+4)*time.Minute), h[len(h)-1].At)
	assert.Equal(t, base.Add(5*time.Minute), h[0].At)
}

func TestCleanSubject(t *testing.T) {
	for _, tc := range []struct {
		kind, id string
		ok       bool
	}{
		{SubjectFinding, "f-1", true},
		{SubjectAsset, " arn:aws:ec2:i-1 ", true},
		{SubjectEdge, "dns-1|resolves_to|lb-1", true},
		{SubjectEdge, "dns-1|lb-1", false},
		{SubjectEdge, "dns-1||lb-1", false},
		{"edge_or_asset", "x", false},
		{SubjectAsset, "", false},
		{SubjectAsset, "a\u202eb", false},
	} {
		_, _, err := cleanSubject(tc.kind, tc.id)
		if tc.ok {
			assert.NoErrorf(t, err, "%s %q", tc.kind, tc.id)
		} else {
			assert.ErrorIsf(t, err, ErrInvalid, "%s %q", tc.kind, tc.id)
		}
	}
}
