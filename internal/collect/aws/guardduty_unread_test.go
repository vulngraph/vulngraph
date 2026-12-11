package aws

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A region whose GuardDuty listing failed or was capped opens one coverage
// finding on the account, so threats left open by a listing that never
// completes are visible as such; a region denied to the connector as a whole
// is not counted, and a sweep where every listing completed closes it.
func TestGuardDutyUnread(t *testing.T) {
	now := time.Now()
	u := &guardDutyUnread{regions: map[string]string{}}
	u.note("eu-west-1", "AccessDeniedException")
	u.note("us-east-1", "the finding listing reached its page cap")
	u.note("ap-east-1", "denied")
	u.drop("ap-east-1")
	var r collect.Result
	u.apply(&r, "111122223333", now)
	require.Len(t, r.Findings, 1)
	f := r.Findings[0]
	require.Equal(t, "aws_guardduty", f.Source)
	require.Equal(t, "coverage", f.Type, "never threat: the listing reconcile closes threats only")
	require.Equal(t, "aws:111122223333", f.ResourceID)
	require.Equal(t, "eu-west-1,us-east-1", f.Metadata["guardduty_unread_regions"])
	require.Contains(t, f.Description, "AccessDeniedException")
	require.Empty(t, r.ClosedFindings)

	var ok collect.Result
	(&guardDutyUnread{regions: map[string]string{}}).apply(&ok, "111122223333", now)
	require.Empty(t, ok.Findings)
	require.Len(t, ok.ClosedFindings, 1)
	require.Equal(t, f.ID, ok.ClosedFindings[0].ID)
	require.Equal(t, finding.ReasonFixed, ok.ClosedFindings[0].Reason)
}
