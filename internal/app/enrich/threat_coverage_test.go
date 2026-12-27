package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A threat source's coverage finding records a read that failed, not a
// detection: it is never floored as a threat, and its must-fix reason says
// what it is rather than "a behavioral threat detection".
func TestThreatCoverageIsNotAThreat(t *testing.T) {
	cases := map[string]finding.Finding{
		"guardduty listing unread": {
			Source: "aws_guardduty", Type: "coverage", CheckID: "aws-guardduty-listing-unread", Severity: finding.SeverityLow,
			ResourceType: "cloud_account", ResourceID: "aws:123456789012",
			Metadata: map[string]string{"guardduty_unread_regions": "me-south-1"},
		},
		"eks cluster not inventoried": {
			Source: "aws_guardduty", Type: "coverage", CheckID: "aws-eks-cluster-not-inventoried", Severity: finding.SeverityHigh,
			ResourceType: "eks_cluster", ResourceID: "arn:aws:eks:us-east-1:123456789012:cluster/c",
		},
		"defender alerts unread": {
			Source: "azure_defender", Type: "coverage", CheckID: "azure-defender-alerts-unread", Severity: finding.SeverityMedium,
			ResourceType: "azure_subscription", ResourceID: "/subscriptions/s",
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			assert.False(t, isThreatFinding(f))
			_, applied, err := ThreatFloor{}.Evaluate(context.Background(), f)
			require.NoError(t, err)
			assert.False(t, applied, "a coverage gap earns no threat floor")

			seed := asset.Asset{ID: f.ResourceID, Type: f.ResourceType, LastSeen: time.Now()}
			class, reason := assessMustFix(context.Background(), f, seed, fakeReach{hops: reachNone, ok: true}, fakeCounter{count: 0}, nil, nil, nil, time.Now())
			assert.Empty(t, class, "a coverage gap is unknown, never routine")
			assert.True(t, len(reason) > len("unknown: ") && reason[:len("unknown: ")] == "unknown: ", reason)
			assert.NotContains(t, reason, "behavioral threat detection")
			assert.Contains(t, reason, "not a threat detection")
		})
	}
	_, reason := assessMustFix(context.Background(), cases["guardduty listing unread"], asset.Asset{}, nil, nil, nil, nil, nil, time.Now())
	assert.Contains(t, reason, "GuardDuty could not be listed in full in me-south-1")
}
