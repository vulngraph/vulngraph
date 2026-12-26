package aws

import (
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A delegated-administrator detector lists its members' findings, so each
// finding names its own account; the security spend rules match on it.
func TestGuardDutyFindingNamesItsAccount(t *testing.T) {
	f := gdtypes.Finding{
		Id: awssdk.String("e1"), Type: awssdk.String("CryptoCurrency:EC2/BitcoinTool.B"), AccountId: awssdk.String("222222222222"),
		Resource: &gdtypes.Resource{InstanceDetails: &gdtypes.InstanceDetails{InstanceId: awssdk.String("i-0abc")}},
	}
	got := mapGuardDutyFinding(f, "det", "us-east-1", gdNow)
	require.Equal(t, "222222222222", got.Metadata[finding.AWSAccountKey])

	f.AccountId = nil
	require.NotContains(t, mapGuardDutyFinding(f, "det", "us-east-1", gdNow).Metadata, finding.AWSAccountKey, "no account is unknown, not empty")
}
