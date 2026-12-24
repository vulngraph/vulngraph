package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// An active compromise is must_fix on the threat itself, but presence is
// weighed by kind: stolen credentials stay usable after their resource is
// gone, while mining or malware on a host known to be gone has nothing left
// to stop on it. A resource never seen is unknown, not gone.
func TestAssessMustFix_ActiveThreatPresence(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	live := asset.Asset{ID: "i-1", Type: "ec2_instance", LastSeen: now.Add(-time.Hour)}
	gone := asset.Asset{ID: "i-1", Type: "ec2_instance", LastSeen: now.Add(-safetyFreshWindow - 24*time.Hour)}
	unseen := asset.Asset{}
	gd := func(id string) finding.Finding {
		return finding.Finding{Source: "aws_guardduty", Type: "threat", CheckID: id, Severity: finding.SeverityHigh, ResourceType: "ec2_instance", ResourceID: "i-1"}
	}
	creds := gd("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS")
	mining := gd("CryptoCurrency:EC2/BitcoinTool.B")
	for _, tc := range []struct {
		name string
		f    finding.Finding
		seed asset.Asset
		want string
	}{
		{"credential exfiltration, resource live", creds, live, MustFix},
		{"credential exfiltration, resource gone", creds, gone, MustFix},
		{"mining, host live", mining, live, MustFix},
		{"mining, host never seen", mining, unseen, MustFix},
		{"mining, host gone", mining, gone, MustFixElevated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := assessMustFix(context.Background(), tc.f, tc.seed, fakeReach{ok: false}, fakeCounter{count: 0}, nil, nil, nil, now)
			require.Equal(t, tc.want, class)
			if tc.want == MustFixElevated {
				require.Contains(t, reason, "resource that is gone")
			}
		})
	}
}
