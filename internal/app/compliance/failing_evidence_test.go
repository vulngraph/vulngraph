package compliance

import (
	"context"
	"errors"
	"testing"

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
	require.NotEmpty(t, fc.Severity)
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
