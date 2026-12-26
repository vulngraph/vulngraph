package aws

import (
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A delegated-administrator detector lists its members' findings, so each
// finding names its own account, and GuardDuty's own times (DetectedAt is the
// sync's): the security spend rules match on both.
func TestGuardDutyFindingNamesItsAccountAndTimes(t *testing.T) {
	f := gdtypes.Finding{
		Id: awssdk.String("e1"), Type: awssdk.String("CryptoCurrency:EC2/BitcoinTool.B"), AccountId: awssdk.String("222222222222"),
		CreatedAt: awssdk.String("2026-06-01T08:00:00.000Z"), UpdatedAt: awssdk.String("2026-06-14T09:00:00.000Z"),
		Resource: &gdtypes.Resource{InstanceDetails: &gdtypes.InstanceDetails{InstanceId: awssdk.String("i-0abc")}},
	}
	got := mapGuardDutyFinding(f, "det", "us-east-1", gdNow)
	require.Equal(t, "222222222222", got.Metadata[finding.AWSAccountKey])
	require.Equal(t, "2026-06-01T08:00:00.000Z", got.Metadata[finding.GuardDutyCreatedAtKey])
	require.Equal(t, "2026-06-14T09:00:00.000Z", got.Metadata[finding.GuardDutyUpdatedAtKey])

	f.AccountId, f.CreatedAt, f.UpdatedAt = nil, nil, nil
	require.Nil(t, mapGuardDutyFinding(f, "det", "us-east-1", gdNow).Metadata, "nothing reported is unknown, not empty")
}

// Findings collapsed onto one (resource, type) keep the earliest creation and
// the latest update of all of them, whichever is the representative.
func TestGuardDutyCollapseKeepsTheWholeSpan(t *testing.T) {
	severe := finding.Finding{Severity: finding.SeverityHigh, Metadata: map[string]string{
		finding.GuardDutyCreatedAtKey: "2026-06-05T00:00:00.000Z", finding.GuardDutyUpdatedAtKey: "2026-06-06T00:00:00.000Z"}}
	recent := finding.Finding{Severity: finding.SeverityLow, Metadata: map[string]string{
		finding.GuardDutyCreatedAtKey: "2026-06-01T00:00:00.000Z", finding.GuardDutyUpdatedAtKey: "2026-06-14T00:00:00.000Z"}}
	created, updated := spanOf(severe, recent)
	setSpan(&severe, created, updated)
	require.Equal(t, "2026-06-01T00:00:00.000Z", severe.Metadata[finding.GuardDutyCreatedAtKey])
	require.Equal(t, "2026-06-14T00:00:00.000Z", severe.Metadata[finding.GuardDutyUpdatedAtKey])

	// The representative can share the map of the finding it was copied from.
	rep := recent
	setSpan(&rep, "2026-05-01T00:00:00.000Z", "2026-06-20T00:00:00.000Z")
	require.Equal(t, "2026-06-01T00:00:00.000Z", recent.Metadata[finding.GuardDutyCreatedAtKey], "the source finding's map is not written through")
}
