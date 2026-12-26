package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeCostSecurity struct {
	rep   costdata.SecurityReport
	err   error
	calls int
}

func (f *fakeCostSecurity) SecurityAnomalies(context.Context) (costdata.SecurityReport, error) {
	f.calls++
	return f.rep, f.err
}

type fakeSecurityFindings struct {
	guardduty []finding.Finding
	listErr   error
	searches  []string
	stored    []finding.Finding
	recorded  []finding.Finding
}

func (f *fakeSecurityFindings) List(_ context.Context, flt finding.Filter) ([]finding.Finding, error) {
	f.searches = append(f.searches, flt.Search)
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []finding.Finding
	for _, g := range f.guardduty {
		if g.Source == flt.Source && strings.Contains(strings.ToLower(g.CheckID+g.Title), strings.ToLower(flt.Search)) {
			out = append(out, g)
		}
	}
	return out, nil
}

func (f *fakeSecurityFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) {
	return f.stored, nil
}

func (f *fakeSecurityFindings) RecordObserved(_ context.Context, found []finding.Finding) error {
	f.recorded = append(f.recorded, found...)
	return nil
}

var (
	costDay      = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	miningAnom   = costdata.SecurityAnomaly{Rule: costdata.RuleEC2NewFamily, Threat: costdata.ThreatCryptomining, Family: costdata.UsageFamilyEC2, Subject: "p4d", AccountID: "111111111111", Region: "us-east-1", RegionKnown: true, UsageTypes: []string{"USE1-BoxUsage:p4d.24xlarge"}, Reason: "new p4d", AmountUSD: 786.43, UsageQty: 24, BaselineDays: 28, BaselineStart: costDay.AddDate(0, 0, -29), BaselineEnd: costDay.AddDate(0, 0, -2), ObservedDate: costDay, EvalStart: costDay.AddDate(0, 0, -1), EvalEnd: costDay, Provisional: true}
	llmjackAnom  = costdata.SecurityAnomaly{Rule: costdata.RuleBedrockNoBaseline, Threat: costdata.ThreatLLMjacking, Family: costdata.UsageFamilyBedrock, AccountID: "111111111111", Region: "us-west-2", RegionKnown: true, UsageTypes: []string{"USW2-MP:USW2_InputTokenCount-Units"}, Reason: "new Bedrock", AmountUSD: 400, BaselineDays: 28, BaselineStart: costDay.AddDate(0, 0, -29), BaselineEnd: costDay.AddDate(0, 0, -2), ObservedDate: costDay, EvalStart: costDay.AddDate(0, 0, -1), EvalEnd: costDay}
	unknownAnom  = costdata.SecurityAnomaly{Rule: costdata.RuleBedrockNoBaseline, Threat: costdata.ThreatLLMjacking, Family: costdata.UsageFamilyBedrock, AccountID: "111111111111", RegionCode: "ZZZ9", UsageTypes: []string{"ZZZ9-x"}, Reason: "new Bedrock", AmountUSD: 400, BaselineDays: 28, BaselineStart: costDay.AddDate(0, 0, -29), ObservedDate: costDay, EvalStart: costDay.AddDate(0, 0, -1), EvalEnd: costDay}
	gdMiningSame = finding.Finding{ID: "gd-1", Source: guardDutySource, Type: "threat", CheckID: "CryptoCurrency:EC2/BitcoinTool.B", Region: "us-east-1", ResourceType: "ec2_instance", ResourceID: "i-0abc", DetectedAt: costDay, Metadata: map[string]string{finding.AWSAccountKey: "111111111111", finding.GuardDutyUpdatedAtKey: "2026-12-26T01:00:00Z"}}
)

func TestCostAnomalyFinding_StableIDAndEvidence(t *testing.T) {
	f := costAnomalyFinding(miningAnom, relatedGuardDuty{}, time.Now())
	again := costAnomalyFinding(miningAnom, relatedGuardDuty{}, time.Now().Add(time.Hour))
	require.Equal(t, f.ID, again.ID, "a rule firing again updates the same finding")

	other := miningAnom
	other.Region = "eu-west-1"
	require.NotEqual(t, f.ID, costAnomalyFinding(other, relatedGuardDuty{}, time.Now()).ID, "the region is part of the identity")
	other = miningAnom
	other.Rule = costdata.RuleEC2Spike
	require.NotEqual(t, f.ID, costAnomalyFinding(other, relatedGuardDuty{}, time.Now()).ID, "the rule is part of the identity")

	require.Equal(t, costAnomalySource, f.Source)
	require.Equal(t, "aws-cost-ec2-new-instance-family", f.CheckID)
	require.Equal(t, finding.SeverityHigh, f.Severity)
	require.Equal(t, "aws_account", f.ResourceType)
	require.Equal(t, "111111111111", f.ResourceID)
	require.Equal(t, "us-east-1", f.Region)
	require.Contains(t, f.Title, "Possible cryptomining")
	require.Contains(t, f.Title, "p4d")
	require.Contains(t, f.Description, "AWS may still revise", "a provisional day says so")
	for k, v := range map[string]string{
		"cost_rule": costdata.RuleEC2NewFamily, "threat": costdata.ThreatCryptomining, "account_id": "111111111111", "region": "us-east-1",
		"subject": "p4d", "amount_usd": "786.43", "usage_qty": "24.00", "observed_date": "2026-12-26", "provisional": "true",
		"usage_types": "USE1-BoxUsage:p4d.24xlarge", "baseline_start": "2026-11-27", "baseline_end": "2026-12-24",
	} {
		require.Equal(t, v, f.Metadata[k], k)
	}
	require.True(t, strings.HasPrefix(f.Metadata["baseline"], "no baseline"))
	require.Equal(t, principalNotFromCost, f.Metadata[costMetaPrincipalNote])
}

func TestCostAnomalyFinding_UnknownRegionIsNotGuessed(t *testing.T) {
	f := costAnomalyFinding(unknownAnom, relatedGuardDuty{}, time.Now())
	require.Empty(t, f.Region)
	require.Equal(t, "ZZZ9", f.Metadata["region_code"])
	require.Equal(t, "false", f.Metadata["region_known"])
	require.Contains(t, f.Title, "unknown region")
}

func TestAddCorrelation(t *testing.T) {
	// Every row's DetectedAt is the last sync, as the collector stamps it; only
	// GuardDuty's own update time says when it saw the activity.
	principal := finding.Finding{ID: "gd-2", Source: guardDutySource, CheckID: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", Region: "us-west-2",
		ResourceType: "iam_role", ResourceID: "arn:aws:iam::111111111111:role/ci", DetectedAt: costDay,
		Metadata: map[string]string{finding.GuardDutyUpdatedAtKey: "2026-12-25T10:00:00.000Z"}}
	otherRegion := principal
	otherRegion.ID, otherRegion.Region = "gd-3", "eu-west-1"
	otherAccount := principal
	otherAccount.ID, otherAccount.ResourceID = "gd-4", "arn:aws:iam::222222222222:role/ci"
	tooOld := principal
	tooOld.ID, tooOld.Metadata = "gd-5", map[string]string{finding.GuardDutyUpdatedAtKey: "2026-09-01T10:00:00.000Z"}
	noWhen := principal
	noWhen.ID, noWhen.Metadata = "gd-7", nil
	unattributed := finding.Finding{ID: "gd-6", Source: guardDutySource, CheckID: "Discovery:IAMUser/AnomalousBehavior", Region: "us-west-2", ResourceType: "AccessKey", DetectedAt: costDay,
		Metadata: map[string]string{finding.GuardDutyUpdatedAtKey: "2026-12-25T10:00:00.000Z"}}

	meta := map[string]string{}
	addCorrelation(meta, llmjackAnom, relatedGuardDuty{findings: []finding.Finding{principal, otherRegion, otherAccount, tooOld, noWhen, unattributed}})
	require.Equal(t, "matched", meta[costMetaCorrelation])
	require.Equal(t, "gd-2", meta[costMetaGuardDuty], "same account (from the role ARN) and region, updated by GuardDuty inside the window")
	require.Equal(t, "arn:aws:iam::111111111111:role/ci", meta[costMetaPrincipal])
	require.NotContains(t, meta, costMetaPrincipalNote)
	require.Equal(t, "gd-7", meta[costMetaGuardDutyNoWhen], "no GuardDuty update time: window unknown, listed apart")

	meta = map[string]string{}
	addCorrelation(meta, llmjackAnom, relatedGuardDuty{findings: []finding.Finding{tooOld}})
	require.True(t, strings.HasPrefix(meta[costMetaCorrelation], "none:"), "a GuardDuty finding last updated before the window is not related, however recently it was synced")

	meta = map[string]string{}
	addCorrelation(meta, llmjackAnom, relatedGuardDuty{findings: []finding.Finding{noWhen}})
	require.True(t, strings.HasPrefix(meta[costMetaCorrelation], "window unknown:"))
	require.NotContains(t, meta, costMetaGuardDuty)

	meta = map[string]string{}
	addCorrelation(meta, llmjackAnom, relatedGuardDuty{})
	require.True(t, strings.HasPrefix(meta[costMetaCorrelation], "none:"))
	require.Equal(t, principalNotFromCost, meta[costMetaPrincipalNote])

	meta = map[string]string{}
	addCorrelation(meta, llmjackAnom, relatedGuardDuty{unread: "GuardDuty findings could not be read"})
	require.True(t, strings.HasPrefix(meta[costMetaCorrelation], "unread:"), "a failed read is never 'no related findings'")
}

func securityWorker(sec *fakeCostSecurity, fs *fakeSecurityFindings) *CostCollectWorker {
	return &CostCollectWorker{
		deps:    &CostCollectDeps{Enabled: true, Connectors: &fakeCostConnectors{list: []connector.Connector{{ID: "c-1", Type: connector.TypeAWS}}}, Costs: &fakeCostCollector{}, AWSConfig: okAWSConfig, Security: sec, Findings: fs},
		metrics: &fakeCostMetrics{},
	}
}

func TestCostCollectWorker_RecordsSecurityFindingsAfterTheRun(t *testing.T) {
	sec := &fakeCostSecurity{rep: costdata.SecurityReport{Status: costdata.SecurityEvaluated, Anomalies: []costdata.SecurityAnomaly{miningAnom, llmjackAnom}}}
	fs := &fakeSecurityFindings{guardduty: []finding.Finding{gdMiningSame}}
	require.NoError(t, securityWorker(sec, fs).Work(context.Background(), nil))
	require.Equal(t, 1, sec.calls)
	require.Len(t, fs.recorded, 2)
	byRule := map[string]finding.Finding{}
	for _, f := range fs.recorded {
		byRule[f.Metadata[costMetaRule]] = f
	}
	mining := byRule[costdata.RuleEC2NewFamily]
	require.Equal(t, "gd-1", mining.Metadata[costMetaGuardDuty], "the account comes from the GuardDuty finding's own metadata")
	require.Equal(t, "CryptoCurrency:EC2/BitcoinTool.B", mining.Metadata[costMetaGuardDutyType])
	require.Contains(t, mining.Description, "CryptoCurrency:EC2/BitcoinTool.B")
	require.True(t, strings.HasPrefix(byRule[costdata.RuleBedrockNoBaseline].Metadata[costMetaCorrelation], "none:"))
	require.Contains(t, fs.searches, "CryptoCurrency:")
	require.Contains(t, fs.searches, "IAMUser/")
}

// A finding a person resolved is not reopened on the same day's evidence; a
// new anomalous day reopens it.
func TestCostCollectWorker_ResolvedFindingStaysResolvedOnTheSameDay(t *testing.T) {
	sec := &fakeCostSecurity{rep: costdata.SecurityReport{Anomalies: []costdata.SecurityAnomaly{miningAnom}}}
	resolved := costAnomalyFinding(miningAnom, relatedGuardDuty{}, time.Now())
	resolved.ResolvedAt = time.Now()
	fs := &fakeSecurityFindings{stored: []finding.Finding{resolved}}
	require.NoError(t, securityWorker(sec, fs).Work(context.Background(), nil))
	require.Empty(t, fs.recorded)

	later := miningAnom
	later.ObservedDate = costDay.AddDate(0, 0, 1)
	sec.rep.Anomalies = []costdata.SecurityAnomaly{later}
	require.NoError(t, securityWorker(sec, fs).Work(context.Background(), nil))
	require.Len(t, fs.recorded, 1)
}

func TestCostCollectWorker_SecurityFailuresRecordNothing(t *testing.T) {
	fs := &fakeSecurityFindings{}
	require.NoError(t, securityWorker(&fakeCostSecurity{err: errors.New("pg down")}, fs).Work(context.Background(), nil))
	require.Empty(t, fs.recorded)

	require.NoError(t, securityWorker(&fakeCostSecurity{rep: costdata.SecurityReport{Status: costdata.SecurityUnknown}}, fs).Work(context.Background(), nil))
	require.Empty(t, fs.recorded, "a report that judged nothing records nothing")

	fs = &fakeSecurityFindings{listErr: errors.New("ch down")}
	require.NoError(t, securityWorker(&fakeCostSecurity{rep: costdata.SecurityReport{Anomalies: []costdata.SecurityAnomaly{miningAnom}}}, fs).Work(context.Background(), nil))
	require.Len(t, fs.recorded, 1, "an unreadable GuardDuty listing still records the anomaly")
	require.True(t, strings.HasPrefix(fs.recorded[0].Metadata[costMetaCorrelation], "unread:"))
}

func TestCostCollectWorker_DisabledRunsNoSecurityRules(t *testing.T) {
	sec := &fakeCostSecurity{}
	w := securityWorker(sec, &fakeSecurityFindings{})
	w.deps.Enabled = false
	require.NoError(t, w.Work(context.Background(), nil))
	require.Zero(t, sec.calls)
}
