package costdata

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
)

// The window every test connector's usage query answered: 30 days ending at
// the newest day, which is provisional.
var (
	secWindowStart = day("2026-11-27")
	secWindowEnd   = day("2026-12-26")
	secNow         = day("2026-12-27").Add(6 * time.Hour)
)

const (
	acctA = "111111111111"
	acctB = "222222222222"
)

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

// daily returns one row per day from..to (inclusive) of a usage type.
func daily(connector, account, family, usageType string, cost, qty float64, from, to string) []UsageSnapshot {
	var out []UsageSnapshot
	for d := day(from); !d.After(day(to)); d = d.AddDate(0, 0, 1) {
		out = append(out, UsageSnapshot{ConnectorID: connector, AccountID: account, Family: family, UsageType: usageType, CostUSD: cost, UsageQty: qty, PeriodDate: d})
	}
	return out
}

func rows(parts ...[]UsageSnapshot) []UsageSnapshot {
	var out []UsageSnapshot
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// baselineEC2 is steady EC2 spend in us-east-1 over the whole baseline, which
// makes us-east-1 a region the organization uses.
func baselineEC2(account string) []UsageSnapshot {
	return daily("c1", account, UsageFamilyEC2, "BoxUsage:m5.large", 50, 240, "2026-11-27", "2026-12-26")
}

func secInput(r []UsageSnapshot) SecurityInput {
	return SecurityInput{
		Now:        secNow,
		Run:        RunState{Known: true, Enabled: true},
		Connectors: []ConnectorRef{{ID: "c1", Name: "org"}},
		Collect:    map[string]CollectStatus{"c1": {ConnectorID: "c1", Outcome: OutcomeOK}},
		Usage:      map[string]UsageStatus{"c1": {ConnectorID: "c1", Outcome: OutcomeOK, WindowStart: secWindowStart, WindowEnd: secWindowEnd}},
		Rows:       r,
		FirstSeen:  map[string]time.Time{acctA: day("2026-09-01"), acctB: day("2026-09-01")},
		Seen:       seenOf(r),
	}
}

// seenOf is what PGRepo.UsageTypesSeen returns for these stored rows.
func seenOf(r []UsageSnapshot) []UsageTypeSeen {
	first := map[[2]string]time.Time{}
	for _, s := range r {
		k := [2]string{s.Family, s.UsageType}
		if f, ok := first[k]; s.CostUSD > 0 && (!ok || s.PeriodDate.Before(f)) {
			first[k] = s.PeriodDate
		}
	}
	var out []UsageTypeSeen
	for k, f := range first {
		out = append(out, UsageTypeSeen{Family: k[0], UsageType: k[1], FirstDay: f})
	}
	return out
}

type firedRule struct {
	Rule, Account, Region, Subject string
}

func fired(rep SecurityReport) []firedRule {
	out := []firedRule{}
	for _, a := range rep.Anomalies {
		out = append(out, firedRule{a.Rule, a.AccountID, a.Region + a.RegionCode, a.Subject})
	}
	return out
}

func TestDetectSecurityAnomalies(t *testing.T) {
	th := DefaultSecurityThresholds()
	cases := []struct {
		name       string
		in         SecurityInput
		th         *SecurityThresholds
		wantStatus string
		want       []firedRule
	}{
		{
			name:       "no data: an evaluated connector with no usage rows judges no account",
			in:         secInput(nil),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name: "one day of history is too short to judge",
			in: func() SecurityInput {
				in := secInput(daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3.5Sonnet-input-tokens", 500, 1e6, "2026-12-26", "2026-12-26"))
				in.FirstSeen = map[string]time.Time{acctA: day("2026-12-26")}
				return in
			}(),
			wantStatus: SecurityUnknown,
			want:       []firedRule{},
		},
		{
			name:       "Bedrock in an account with no Bedrock baseline",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3.5Sonnet-input-tokens", 400, 1e6, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockNoBaseline, acctA, "us-east-1", ""}},
		},
		{
			name: "Marketplace-billed Bedrock model in a new region of an account that uses Bedrock elsewhere",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 5, 1e4, "2026-11-27", "2026-12-26"),
				daily("c1", acctA, UsageFamilyBedrock, "USW2-MP:USW2_InputTokenCount-Units", 300, 1e6, "2026-12-25", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockNoBaseline, acctA, "us-west-2", ""}, {RuleBedrockUnusualRegion, acctA, "us-west-2", ""}},
		},
		{
			name: "Bedrock spike over the region's baseline",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 10, 1e4, "2026-11-27", "2026-12-24"),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 90, 1e5, "2026-12-25", "2026-12-25"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockSpike, acctA, "us-east-1", ""}},
		},
		{
			name: "Bedrock under the spike multiple is not reported",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 30, 1e4, "2026-11-27", "2026-12-24"),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 80, 1e5, "2026-12-25", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name:       "new Bedrock spend below the dollar floor is not reported",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 19.99, 1e4, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name:       "a GPU family the account never ran",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "USE1-SpotUsage:g5.12xlarge", 120, 24, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleEC2NewFamily, acctA, "us-east-1", "g5"}, {RuleEC2Spike, acctA, "us-east-1", ""}},
		},
		{
			name: "a GPU family the baseline already ran is not new",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyEC2, "USE1-BoxUsage:p4d.24xlarge", 30, 1, "2026-11-27", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name:       "a new large non-GPU instance type",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "BoxUsage:c5.metal", 40, 10, "2026-12-25", "2026-12-25"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleEC2NewLargeType, acctA, "us-east-1", "c5.metal"}},
		},
		{
			name:       "EC2 in a region no account used in the baseline",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:c6i.4xlarge", 60, 48, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleEC2UnusualRegion, acctA, "ap-south-1", ""}},
		},
		{
			name: "a region another account used in the baseline is not unusual",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctB, UsageFamilyEC2, "APS3-BoxUsage:m5.large", 25, 24, "2026-11-27", "2026-12-26"),
				daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:m5.large", 25, 48, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name: "an allowlisted region is not unusual",
			in:   secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:c6i.4xlarge", 60, 48, "2026-12-26", "2026-12-26"))),
			th: func() *SecurityThresholds {
				t := DefaultSecurityThresholds()
				t.AllowedRegions = []string{"ap-south-1"}
				return &t
			}(),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name:       "an unknown region prefix never seen before is reported as an unknown region, not read as clean",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "ZZZ9-Claude-input-tokens", 200, 1e6, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockNoBaseline, acctA, "ZZZ9", ""}, {RuleBedrockUnusualRegion, acctA, "ZZZ9", ""}},
		},
		{
			name:       "EC2 under an unknown prefix never seen before is an unknown region",
			in:         secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "QQQ7-BoxUsage:c6i.large", 30, 48, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleEC2UnusualRegion, acctA, "QQQ7", ""}},
		},
		{
			name: "an unknown prefix the organization already used is not unusual",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyEC2, "QQQ7-BoxUsage:c6i.large", 30, 48, "2026-11-27", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name: "steady Bedrock in a region with no EC2 is not unusual",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctA, UsageFamilyBedrock, "USW2-Claude3Haiku-input-tokens", 40, 1e4, "2026-11-27", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{},
		},
		{
			name: "a region where another account runs Bedrock steadily is not unusual",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctB, UsageFamilyBedrock, "USW2-Claude3Haiku-input-tokens", 40, 1e4, "2026-11-27", "2026-12-26"),
				daily("c1", acctA, UsageFamilyBedrock, "USW2-Claude3Haiku-input-tokens", 40, 1e4, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockNoBaseline, acctA, "us-west-2", ""}},
		},
		{
			name: "a region an unjudged account used is not unusual",
			in: func() SecurityInput {
				in := secInput(rows(baselineEC2(acctA),
					daily("c1", acctB, UsageFamilyEC2, "APS3-BoxUsage:m5.large", 25, 24, "2026-12-20", "2026-12-26"),
					daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:c6i.4xlarge", 60, 48, "2026-12-26", "2026-12-26")))
				in.FirstSeen[acctB] = day("2026-12-20")
				return in
			}(),
			wantStatus: SecurityPartial,
			want:       []firedRule{},
		},
		{
			name: "a connector never read leaves the region rules unknown",
			in: func() SecurityInput {
				in := secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:c6i.4xlarge", 60, 48, "2026-12-26", "2026-12-26")))
				in.Connectors = append(in.Connectors, ConnectorRef{ID: "c2", Name: "member"})
				return in
			}(),
			wantStatus: SecurityPartial,
			want:       []firedRule{},
		},
		{
			name: "multi-account: each account is judged on its own baseline",
			in: secInput(rows(baselineEC2(acctA),
				daily("c1", acctB, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 50, 1e4, "2026-11-27", "2026-12-26"),
				daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 50, 1e4, "2026-12-26", "2026-12-26"))),
			wantStatus: SecurityEvaluated,
			want:       []firedRule{{RuleBedrockNoBaseline, acctA, "us-east-1", ""}},
		},
		{
			name: "collection switched off is not enabled",
			in: func() SecurityInput {
				in := secInput(baselineEC2(acctA))
				in.Run = RunState{Known: true, Enabled: false}
				return in
			}(),
			wantStatus: SecurityNotEnabled,
			want:       []firedRule{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			use := th
			if tc.th != nil {
				use = *tc.th
			}
			rep := DetectSecurityAnomalies(tc.in, use)
			require.Equal(t, tc.wantStatus, rep.Status, rep.Reason)
			require.Equal(t, tc.want, fired(rep))
		})
	}
}

// Every result says what was seen, against what, where and when.
func TestDetectSecurityAnomalies_ResultCarriesItsEvidence(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 10, 1e4, "2026-11-27", "2026-12-24"),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 100, 1e5, "2026-12-26", "2026-12-26"),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-output-tokens", 20, 1e3, "2026-12-26", "2026-12-26")))
	rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Len(t, rep.Anomalies, 1)
	a := rep.Anomalies[0]
	require.Equal(t, RuleBedrockSpike, a.Rule)
	require.Equal(t, ThreatLLMjacking, a.Threat)
	require.Equal(t, acctA, a.AccountID)
	require.True(t, a.RegionKnown)
	require.Equal(t, "us-east-1", a.Region)
	require.Equal(t, []string{"USE1-Claude3Haiku-input-tokens", "USE1-Claude3Haiku-output-tokens"}, a.UsageTypes, "costliest first")
	require.InDelta(t, 120, a.AmountUSD, 1e-9)
	require.True(t, a.BaselineKnown)
	require.Equal(t, 28, a.BaselineDays)
	require.InDelta(t, 10, a.BaselineUSD, 1e-9)
	require.Equal(t, secWindowStart, a.BaselineStart)
	require.Equal(t, day("2026-12-24"), a.BaselineEnd)
	require.Equal(t, day("2026-12-25"), a.EvalStart)
	require.Equal(t, day("2026-12-26"), a.ObservedDate)
	require.True(t, a.Provisional, "the newest day may still be revised")
	require.Contains(t, a.Reason, "12.0×")
}

// The newest day is never part of its own baseline, and an anomaly on the
// day before it is not provisional.
func TestDetectSecurityAnomalies_ProvisionalNewestDay(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 300, 1e6, "2026-12-25", "2026-12-25")))
	rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Len(t, rep.Anomalies, 1)
	require.False(t, rep.Anomalies[0].Provisional)
	require.False(t, rep.Anomalies[0].BaselineKnown, "spend only on the evaluated days is no baseline")
	require.Zero(t, rep.Anomalies[0].BaselineUSD)

	in = secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-Claude3Haiku-input-tokens", 300, 1e6, "2026-12-26", "2026-12-26")))
	rep = DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Len(t, rep.Anomalies, 1)
	require.True(t, rep.Anomalies[0].Provisional)
}

// Missing data is unknown, never clean.
func TestDetectSecurityAnomalies_DegradedConnectorsAreUnknown(t *testing.T) {
	cases := []struct {
		name       string
		collect    CollectStatus
		usage      UsageStatus
		wantStatus string
		wantReason string
	}{
		{"usage never collected", CollectStatus{Outcome: OutcomeOK}, UsageStatus{}, SecurityUnknown, "not collected yet"},
		{"usage query failed", CollectStatus{Outcome: OutcomeOK}, UsageStatus{Outcome: OutcomeAPIError, AttemptAt: secNow}, SecurityUnknown, "usage query failed"},
		{"usage past the page cap", CollectStatus{Outcome: OutcomeOK}, UsageStatus{Outcome: OutcomeTruncated, AttemptAt: secNow}, SecurityUnknown, "usage query failed (truncated)"},
		{"usage query refused", CollectStatus{Outcome: OutcomeOK}, UsageStatus{Outcome: OutcomePermissionDenied}, SecurityNotEnabled, "not enabled: missing permission ce:GetCostAndUsage"},
		{"service query refused", CollectStatus{Outcome: OutcomePermissionDenied}, UsageStatus{}, SecurityNotEnabled, "not enabled: missing permission ce:GetCostAndUsage"},
		{"usage stale", CollectStatus{Outcome: OutcomeOK}, UsageStatus{Outcome: OutcomeOK, WindowStart: secWindowStart.AddDate(0, 0, -10), WindowEnd: secWindowEnd.AddDate(0, 0, -10)}, SecurityUnknown, "stale"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 900, 1, "2026-12-26", "2026-12-26")))
			in.Collect = map[string]CollectStatus{"c1": tc.collect}
			in.Usage = map[string]UsageStatus{"c1": tc.usage}
			rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
			require.Equal(t, tc.wantStatus, rep.Status)
			require.Empty(t, rep.Anomalies, "nothing is judged on rows a degraded connector holds")
			require.Len(t, rep.Connectors, 1)
			require.Equal(t, tc.wantStatus, rep.Connectors[0].Status)
			require.Contains(t, rep.Connectors[0].Reason, tc.wantReason)
		})
	}
}

// One evaluated and one unknown connector is partial: the anomalies cover
// only the first connector's accounts.
func TestDetectSecurityAnomalies_PartialCoverage(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 900, 1, "2026-12-26", "2026-12-26")))
	in.Connectors = append(in.Connectors, ConnectorRef{ID: "c2", Name: "member"})
	rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Equal(t, SecurityPartial, rep.Status)
	require.Len(t, rep.Anomalies, 1)
	require.Equal(t, SecurityUnknown, rep.Connectors[1].Status)
}

// An unread connector leaves the region rules unknown, with the reason.
func TestDetectSecurityAnomalies_IncompleteRegionUseIsUnknown(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA), daily("c1", acctA, UsageFamilyEC2, "APS3-BoxUsage:c6i.4xlarge", 60, 48, "2026-12-26", "2026-12-26")))
	rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Equal(t, SecurityEvaluated, rep.RegionRulesStatus)
	require.Equal(t, []string{"us-east-1"}, rep.OrgRegions)

	in.Connectors = append(in.Connectors, ConnectorRef{ID: "c2", Name: "member"})
	rep = DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Equal(t, SecurityUnknown, rep.RegionRulesStatus)
	require.Contains(t, rep.RegionRulesReason, "member")
	require.Empty(t, rep.Anomalies)
}

// An account two connectors read is judged once, from the newer window.
func TestDetectSecurityAnomalies_AccountReadTwiceCountsOnce(t *testing.T) {
	in := secInput(rows(baselineEC2(acctA),
		daily("c2", acctA, UsageFamilyEC2, "BoxUsage:m5.large", 50, 240, "2026-11-27", "2026-12-26"),
		daily("c1", acctA, UsageFamilyBedrock, "USE1-x", 900, 1, "2026-12-26", "2026-12-26"),
		daily("c2", acctA, UsageFamilyBedrock, "USE1-x", 900, 1, "2026-12-26", "2026-12-26")))
	in.Connectors = append(in.Connectors, ConnectorRef{ID: "c2", Name: "member"})
	in.Collect["c2"] = CollectStatus{Outcome: OutcomeOK}
	in.Usage["c2"] = in.Usage["c1"]
	rep := DetectSecurityAnomalies(in, DefaultSecurityThresholds())
	require.Equal(t, SecurityEvaluated, rep.Status)
	require.Len(t, rep.Anomalies, 1)
	require.InDelta(t, 900, rep.Anomalies[0].AmountUSD, 1e-9, "not summed across the two connectors")
}

func TestParseUsageType(t *testing.T) {
	cases := []struct {
		family, raw                   string
		region, code                  string
		known                         bool
		instType, instFamily, instCls string
		large                         bool
	}{
		{UsageFamilyEC2, "BoxUsage:t3.micro", "us-east-1", "", true, "t3.micro", "t3", "t", false},
		{UsageFamilyEC2, "USW2-SpotUsage:p4d.24xlarge", "us-west-2", "USW2", true, "p4d.24xlarge", "p4d", "p", true},
		{UsageFamilyEC2, "EUC1-DedicatedUsage:x2iedn.16xlarge", "eu-central-1", "EUC1", true, "x2iedn.16xlarge", "x2iedn", "x", true},
		{UsageFamilyEC2, "APN1-BoxUsage:m7i.metal-48xl", "ap-northeast-1", "APN1", true, "m7i.metal-48xl", "m7i", "m", true},
		{UsageFamilyEC2, "USE2-HostUsage:inf2", "us-east-2", "USE2", true, "inf2", "inf2", "inf", false},
		{UsageFamilyEC2, "USE1-BoxUsage:c5.12xlarge", "us-east-1", "USE1", true, "c5.12xlarge", "c5", "c", false},
		{UsageFamilyEC2, "XYZ7-BoxUsage:c5.large", "", "XYZ7", false, "c5.large", "c5", "c", false},
		{UsageFamilyEC2, "USE1-EBSOptimized:c5.large", "us-east-1", "USE1", true, "", "", "", false},
		{UsageFamilyEC2, "BoxUsage", "us-east-1", "", true, "", "", "", false},
		{UsageFamilyBedrock, "USE1-Claude3.5Sonnet-input-tokens", "us-east-1", "USE1", true, "", "", "", false},
		{UsageFamilyBedrock, "Claude3.5Sonnet-input-tokens", "", "", false, "", "", "", false},
		// Verified against the AWS Price List API's regional offer files.
		{UsageFamilyEC2, "MXC1-BoxUsage:m7i.large", "mx-central-1", "MXC1", true, "m7i.large", "m7i", "m", false},
		{UsageFamilyEC2, "APS7-BoxUsage:m7i.large", "ap-southeast-5", "APS7", true, "m7i.large", "m7i", "m", false},
		{UsageFamilyEC2, "APS9-BoxUsage:m7i.large", "ap-southeast-7", "APS9", true, "m7i.large", "m7i", "m", false},
		{UsageFamilyEC2, "APE2-BoxUsage:m7i.large", "ap-east-2", "APE2", true, "m7i.large", "m7i", "m", false},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			ut := ParseUsageType(tc.family, tc.raw)
			require.Equal(t, tc.region, ut.Region)
			require.Equal(t, tc.code, ut.RegionCode)
			require.Equal(t, tc.known, ut.RegionKnown)
			require.Equal(t, tc.instType, ut.InstanceType)
			require.Equal(t, tc.instFamily, ut.InstanceFamily)
			require.Equal(t, tc.instCls, ut.InstanceClass)
			require.Equal(t, tc.large, ut.Large)
		})
	}
}

// costdata stores the family the collector tags each row with.
func TestUsageFamiliesMatchTheCollector(t *testing.T) {
	require.Equal(t, collectaws.UsageFamilyEC2, UsageFamilyEC2)
	require.Equal(t, collectaws.UsageFamilyBedrock, UsageFamilyBedrock)
}
