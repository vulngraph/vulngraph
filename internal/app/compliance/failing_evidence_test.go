package compliance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// TestCompute_FailingControlsNameTheirChecksAndResources: a failing control
// says which of its checks fail, how to fix each, and how many distinct live
// resources they fail on. A failing check whose findings name no resource
// leaves the count unknown, never zero; IaC and dead-resource findings never
// count.
func TestCompute_FailingControlsNameTheirChecksAndResources(t *testing.T) {
	fs := livenessAwareFindings{findings: []finding.Finding{
		{Source: "cspm", CheckID: "aws-ec2-public-ip", ResourceID: "i-1"},
		{Source: "cspm", CheckID: "aws-ec2-public-ip", ResourceID: "i-2"},
		{Source: "cspm", CheckID: "aws-ec2-public-ip", ResourceID: "i-gone"},
		{Source: finding.SourceIaC, CheckID: "aws-ec2-public-ip", ResourceID: "org/repo"},
		{Source: "cspm", CheckID: "aws-security-group-world-open-admin-port", ResourceID: "sg-1"},
		{Source: "cspm", CheckID: "aws-sg-open-all-ports"},
		{Source: "cspm", CheckID: "aws-privesc-18", ResourceID: "arn:aws:iam::1:role/r"},
	}, dead: map[string]bool{"i-gone": true}}
	cov, err := NewService(fs, &fakeInventory{}, checks.Default(), freshAWS()).Compute(context.Background())
	require.NoError(t, err)

	ec2 := statusOf(t, cov, "CIS-AWS-4.1")
	require.Equal(t, StateFailing, ec2.State)
	require.Len(t, ec2.FailingChecks, 1)
	fc := ec2.FailingChecks[0]
	require.Equal(t, "aws-ec2-public-ip", fc.CheckID)
	require.NotEmpty(t, fc.Title)
	require.NotEmpty(t, fc.Remediation)
	require.NotEmpty(t, fc.CatalogSeverity)
	require.Equal(t, 2, fc.Resources, "the dead instance and the repository declaring one are not failing resources")
	require.True(t, fc.ResourcesKnown)
	require.Equal(t, 2, ec2.FailingResources)
	require.True(t, ec2.FailingResourcesKnown)

	sg := statusOf(t, cov, "CIS-AWS-5.1")
	require.Equal(t, []string{"aws-security-group-world-open-admin-port", "aws-sg-open-all-ports"},
		[]string{sg.FailingChecks[0].CheckID, sg.FailingChecks[1].CheckID})
	require.True(t, sg.FailingChecks[0].ResourcesKnown)
	require.False(t, sg.FailingChecks[1].ResourcesKnown, "findings without a resource are unmeasured")
	require.False(t, sg.FailingResourcesKnown, "one unmeasured failing check leaves the control's count unknown, not 1")

	iam := statusOf(t, cov, "SOC2-CC6.3-AWS")
	require.Len(t, iam.FailingChecks, 1)
	require.Equal(t, "Privilege escalation: ec2:ModifyInstanceAttribute", iam.FailingChecks[0].Title)
	require.NotEmpty(t, iam.FailingChecks[0].Remediation)

	for _, st := range cov.Controls {
		if st.State != StateFailing {
			require.Empty(t, st.FailingChecks, st.Control.ID)
		}
	}
}

// TestCompute_FailingChecksReportTheirGradedFindings: a failing check
// reports how its findings were graded, apart from the check's catalog
// severity. A critical catalog check whose findings were graded mostly medium
// and high, most of them in the monitor band, says so; a finding not yet
// scored is unscored, never the lowest band; a dead resource, an IaC
// declaration and a resource marked intended are not counted.
func TestCompute_FailingChecksReportTheirGradedFindings(t *testing.T) {
	const id = "aws-privesc-11"
	fs := livenessAwareFindings{findings: []finding.Finding{
		{Source: "ciem", CheckID: id, ResourceID: "r1", Severity: finding.SeverityMedium, ScoreBand: "monitor"},
		{Source: "ciem", CheckID: id, ResourceID: "r2", Severity: finding.SeverityMedium, ScoreBand: "monitor"},
		{Source: "ciem", CheckID: id, ResourceID: "r3", Severity: finding.SeverityHigh, ScoreBand: "monitor"},
		{Source: "ciem", CheckID: id, ResourceID: "r4", Severity: finding.SeverityCritical, ScoreBand: "high"},
		{Source: "ciem", CheckID: id, ResourceID: "r5", Severity: finding.SeverityHigh},
		{Source: "ciem", CheckID: id, ResourceID: "r-gone", Severity: finding.SeverityCritical, ScoreBand: "page"},
		{Source: finding.SourceIaC, CheckID: id, ResourceID: "org/repo", Severity: finding.SeverityCritical, ScoreBand: "page"},
		{Source: "ciem", CheckID: id, ResourceID: "r-intended", Severity: finding.SeverityCritical, ScoreBand: "page"},
	}, dead: map[string]bool{"r-gone": true}}
	svc := NewService(fs, &fakeInventory{}, checks.Default(), freshAWS()).
		WithExceptions(&fakeExceptions{rows: []Exception{{ControlID: "SOC2-CC6.3-AWS", CheckID: id, ResourceID: "r-intended",
			Reason: "break-glass", ExpiresAt: time.Now().Add(24 * time.Hour)}}}, &fakeAudit{})
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)

	st := statusOf(t, cov, "SOC2-CC6.3-AWS")
	require.Len(t, st.FailingChecks, 1)
	fc := st.FailingChecks[0]
	require.Equal(t, "critical", fc.CatalogSeverity, "the catalog value is kept, labelled as the catalog's")
	require.Equal(t, &GradedFindings{
		Findings:    5,
		BySeverity:  map[string]int{"medium": 2, "high": 2, "critical": 1},
		ByScoreBand: map[string]int{"monitor": 3, "high": 1},
		Unscored:    1,
		MaxSeverity: "critical",
	}, fc.Graded)

	resp := NewCoverageResponse(cov, false)
	for _, c := range resp.Controls {
		if c.Control.ID == "SOC2-CC6.3-AWS" {
			require.Equal(t, 5, c.FailingChecks[0].Graded.Findings)
			require.Equal(t, "critical", c.FailingChecks[0].CatalogSeverity)
		}
	}
}

// TestGradedOf: no counted finding is not a measurement (nil), and the worst
// graded severity wins whatever the map order.
func TestGradedOf(t *testing.T) {
	require.Nil(t, gradedOf(finding.GradeCounts{}))
	require.Nil(t, gradedOf(finding.GradeCounts{BySeverity: map[finding.Severity]int{}, ByScoreBand: map[string]int{}}))
	for range 20 {
		g := gradedOf(finding.GradeCounts{
			BySeverity:  map[finding.Severity]int{finding.SeverityLow: 1, finding.SeverityHigh: 2, finding.SeverityInfo: 1, "odd": 1},
			ByScoreBand: map[string]int{"": 2, "pipeline": 3},
		})
		require.Equal(t, "high", g.MaxSeverity)
		require.Equal(t, 5, g.Findings)
		require.Equal(t, 2, g.Unscored)
		require.Equal(t, map[string]int{"pipeline": 3}, g.ByScoreBand)
	}
}

type openResourcesErr struct{ fakeFindings }

func (openResourcesErr) OpenResourceCounts(context.Context, []finding.ControlCheck) (map[string]finding.ResourceCount, map[string]finding.ResourceCount, error) {
	return nil, nil, errors.New("ch down")
}

func (openResourcesErr) OpenResourceSets(context.Context, []string) (map[string]finding.CheckResources, error) {
	return nil, errors.New("ch down")
}

// TestCompute_UnreadFailingResourcesIsAnError: a failing control's resources
// that could not be read are an error, never a count of zero.
func TestCompute_UnreadFailingResourcesIsAnError(t *testing.T) {
	fs := openResourcesErr{fakeFindings{findings: []finding.Finding{{Source: "cspm", CheckID: "aws-ec2-public-ip", ResourceID: "i-1"}}}}
	_, err := NewService(fs, &fakeInventory{}, checks.Default(), freshAWS()).Compute(context.Background())
	require.ErrorContains(t, err, "ch down")
}
