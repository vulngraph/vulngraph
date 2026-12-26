package costdata

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/require"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
)

type fakeUsageRepo struct {
	saved     []UsageSnapshot
	saveErr   error
	statuses  map[string]UsageStatus
	window    []UsageSnapshot
	firstSeen map[string]time.Time
}

func (f *fakeUsageRepo) SaveUsageSnapshots(_ context.Context, snaps []UsageSnapshot) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = append(f.saved, snaps...)
	return nil
}

func (f *fakeUsageRepo) PruneUsageSnapshots(context.Context, string, int) error { return nil }

func (f *fakeUsageRepo) SaveUsageStatus(_ context.Context, st UsageStatus) error {
	if f.statuses == nil {
		f.statuses = map[string]UsageStatus{}
	}
	f.statuses[st.ConnectorID] = st
	return nil
}

func (f *fakeUsageRepo) ListUsageStatuses(context.Context) ([]UsageStatus, error) {
	var out []UsageStatus
	for _, st := range f.statuses {
		out = append(out, st)
	}
	return out, nil
}

func (f *fakeUsageRepo) ListUsageWindow(context.Context) ([]UsageSnapshot, error) {
	return f.window, nil
}

func (f *fakeUsageRepo) AccountFirstSeen(context.Context) (map[string]time.Time, error) {
	return f.firstSeen, nil
}

func (f *fakeUsageRepo) UsageTypesSeen(context.Context) ([]UsageTypeSeen, error) {
	return seenOf(f.window), nil
}

// collectNow is 2026-12-27 06:00 UTC: the usage window is the 30 days
// 2026-11-27 through 2026-12-26.
var collectNow = time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

func securityService(repo *fakeRepo, usage *fakeUsageRepo, costs []collectaws.CostEntry, fetch usageFetcher) *Service {
	svc := NewService(repo).WithSecurityUsage(usage, DefaultSecurityThresholds())
	svc.now = func() time.Time { return collectNow }
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) { return costs, nil }
	svc.fetchUsage = fetch
	return svc
}

var serviceRows = []collectaws.CostEntry{
	{AccountID: acctA, Service: "Amazon Elastic Compute Cloud - Compute", CostUSD: 50, Date: day("2026-12-26")},
	{AccountID: acctA, Service: "Claude 3.5 Sonnet (Amazon Bedrock Edition)", CostUSD: 400, Date: day("2026-12-26")},
	{AccountID: acctA, Service: "Amazon Bedrock", CostUSD: 4, Date: day("2026-12-26")},
}

func TestCollect_StoresUsageWithItsWindow(t *testing.T) {
	var gotStart, gotEnd time.Time
	var gotBedrock []string
	usage := &fakeUsageRepo{}
	svc := securityService(&fakeRepo{}, usage, serviceRows, func(_ context.Context, _ awssdk.Config, start, end time.Time, bedrock []string) ([]collectaws.UsageEntry, error) {
		gotStart, gotEnd, gotBedrock = start, end, bedrock
		return []collectaws.UsageEntry{
			{AccountID: "", Family: collectaws.UsageFamilyBedrock, UsageType: "USE1-MP:USE1_InputTokenCount-Units", CostUSD: 400, UsageQty: 1e6, Date: day("2026-12-26")},
		}, nil
	})
	st, err := svc.Collect(context.Background(), "c1", acctB, awssdk.Config{})
	require.NoError(t, err)
	require.Equal(t, OutcomeOK, st.Outcome)
	require.Equal(t, OutcomeOK, st.UsageOutcome)
	require.Equal(t, day("2026-11-27"), gotStart)
	require.Equal(t, day("2026-12-26"), gotEnd)
	require.Equal(t, []string{"Claude 3.5 Sonnet (Amazon Bedrock Edition)", "Amazon Bedrock"}, gotBedrock)
	require.Len(t, usage.saved, 1)
	require.Equal(t, acctB, usage.saved[0].AccountID, "a row naming no account belongs to the connector's")
	require.Equal(t, UsageStatus{ConnectorID: "c1", Outcome: OutcomeOK, AttemptAt: collectNow, WindowStart: gotStart, WindowEnd: gotEnd}, usage.statuses["c1"])
}

// The service query stored its rows; the usage query was refused. The
// service outcome stands and the usage outcome is recorded apart, so the
// rules read the connector as not enabled instead of clean.
func TestCollect_UsageFailureIsRecordedApart(t *testing.T) {
	for name, tc := range map[string]struct {
		fetchErr error
		saveErr  error
		want     string
	}{
		"refused":      {fetchErr: apiErr{"AccessDeniedException"}, want: OutcomePermissionDenied},
		"failed":       {fetchErr: errors.New("dial tcp: timeout"), want: OutcomeAPIError},
		"not storable": {saveErr: errors.New("pg down"), want: OutcomeStoreError},
		"past the cap": {fetchErr: fmt.Errorf("ec2_compute: %w", collectaws.ErrUsagePageCap), want: OutcomeTruncated},
	} {
		t.Run(name, func(t *testing.T) {
			repo, usage := &fakeRepo{}, &fakeUsageRepo{saveErr: tc.saveErr}
			svc := securityService(repo, usage, serviceRows, func(context.Context, awssdk.Config, time.Time, time.Time, []string) ([]collectaws.UsageEntry, error) {
				return []collectaws.UsageEntry{{AccountID: acctA, Family: collectaws.UsageFamilyEC2, UsageType: "BoxUsage:m5.large", Date: day("2026-12-26")}}, tc.fetchErr
			})
			st, err := svc.Collect(context.Background(), "c1", acctA, awssdk.Config{})
			require.NoError(t, err)
			require.Equal(t, OutcomeOK, st.Outcome)
			require.Len(t, repo.saved, 3)
			require.Equal(t, tc.want, st.UsageOutcome)
			require.Equal(t, tc.want, usage.statuses["c1"].Outcome)
			require.False(t, usage.statuses["c1"].Answered())
		})
	}
}

func TestCollect_WithoutSecurityUsageMakesNoUsageQuery(t *testing.T) {
	svc := NewService(&fakeRepo{})
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) { return serviceRows, nil }
	svc.fetchUsage = func(context.Context, awssdk.Config, time.Time, time.Time, []string) ([]collectaws.UsageEntry, error) {
		t.Fatal("usage query made without the security rules wired")
		return nil, nil
	}
	st, err := svc.Collect(context.Background(), "c1", acctA, awssdk.Config{})
	require.NoError(t, err)
	require.Empty(t, st.UsageOutcome)
}

func TestSecurityAnomalies_Unwired(t *testing.T) {
	_, err := NewService(&fakeRepo{}).SecurityAnomalies(context.Background())
	require.ErrorIs(t, err, ErrSecurityUnavailable)
}

func TestSecurityAnomalies_ReadsWhatIsStored(t *testing.T) {
	repo := &fakeRepo{
		connectors: []ConnectorRef{{ID: "c1", Name: "org"}},
		statuses:   map[string]CollectStatus{"c1": {ConnectorID: "c1", Outcome: OutcomeOK}},
		run:        RunState{Known: true, Enabled: true},
	}
	usage := &fakeUsageRepo{
		statuses:  map[string]UsageStatus{"c1": {ConnectorID: "c1", Outcome: OutcomeOK, WindowStart: secWindowStart, WindowEnd: secWindowEnd}},
		window:    rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 400, 1, "2026-12-26", "2026-12-26")),
		firstSeen: map[string]time.Time{acctA: day("2026-09-01")},
	}
	svc := securityService(repo, usage, nil, nil)
	rep, err := svc.SecurityAnomalies(context.Background())
	require.NoError(t, err)
	require.Equal(t, SecurityEvaluated, rep.Status)
	require.Len(t, rep.Anomalies, 1)
	require.Equal(t, RuleBedrockNoBaseline, rep.Anomalies[0].Rule)
}
