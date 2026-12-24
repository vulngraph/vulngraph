package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fixedBlast int

func (b fixedBlast) BlastRadiusCount(context.Context, string, int) (int, error) { return int(b), nil }

// The live shape: role staging-web, aws-privesc-15 (sts:AssumeRole), a modeled
// internet path, blast radius 9. Its only assumable target had an unknown
// privilege tier. Unknown is weighed in its own class (unproven, below
// elevated), never promoted to must_fix, never held at elevated beside proven
// paths and never dropped to routine for being unknown. A finding the old
// engine wrote without a verdict keeps the earlier treatment.
func TestAssessMustFix_EscalationVerdictDecidesPromotion(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{
		ID: "arn:aws:iam::111111111111:role/staging-web", Type: "iam_role", Provider: asset.ProviderAWS,
		LastSeen: now, Metadata: map[string]string{"trust_entry": "service"},
	}
	privesc := func(checkID, verdict string) finding.Finding {
		f := finding.Finding{
			ID: "f", Source: "cspm", Type: "ciem_privesc", CheckID: checkID,
			ResourceID: seed.ID, ResourceType: "iam_role",
		}
		if verdict != "" {
			f.Metadata = map[string]string{finding.EscalationKey: verdict}
		}
		return f
	}
	tests := []struct {
		name       string
		f          finding.Finding
		wantClass  string
		wantReason string
	}{
		{"assume-chain to an unread target (live)", privesc("aws-privesc-15", finding.EscalationUnknown), MustFixUnproven, unknownEscalationDetail},
		{"assume-chain to a known admin", privesc("aws-privesc-15", finding.EscalationProven), MustFix, "active privilege-escalation path"},
		{"written before the verdict existed", privesc("aws-privesc-15", ""), MustFix, "active privilege-escalation path"},
		{"unrecognised verdict value reads as before", privesc("aws-privesc-15", "disproven"), MustFix, "active privilege-escalation path"},
		{"grant-writing technique", privesc("aws-privesc-06", finding.EscalationProven), MustFix, "active privilege-escalation path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := assessMustFix(context.Background(), tc.f, seed, fakeReach{hops: 2, ok: true}, fixedBlast(9), nil, nil, nil, now)
			require.Equal(t, tc.wantClass, class)
			require.Contains(t, reason, tc.wantReason)
		})
	}

	t.Run("unknown with no reach or blast is unproven, never routine", func(t *testing.T) {
		class, reason := assessMustFix(context.Background(), privesc("aws-privesc-15", finding.EscalationUnknown), seed, nil, nil, nil, nil, nil, now)
		require.Equal(t, MustFixUnproven, class)
		require.Contains(t, reason, unknownEscalationDetail)
	})
}

func TestPrivescEscalation(t *testing.T) {
	ciemF := func(verdict string) finding.Finding {
		f := finding.Finding{Type: "ciem_privesc", CheckID: "aws-privesc-15"}
		if verdict != "" {
			f.Metadata = map[string]string{finding.EscalationKey: verdict}
		}
		return f
	}
	tests := []struct {
		name string
		f    finding.Finding
		want string
	}{
		{"proven", ciemF(finding.EscalationProven), finding.EscalationProven},
		{"unknown", ciemF(finding.EscalationUnknown), finding.EscalationUnknown},
		{"no stamp reads as before", ciemF(""), finding.EscalationProven},
		{"non-CIEM privesc producer", finding.Finding{Type: "k8s_rbac", CheckID: "k8s-rbac-privesc-escalate", Metadata: map[string]string{finding.EscalationKey: finding.EscalationUnknown}}, finding.EscalationProven},
		{"not privesc", finding.Finding{Type: "ciem_privesc", CheckID: "aws-s3-public"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, privescEscalation(tc.f))
		})
	}
}

// An unknown escalation whose targets in other accounts could not be read is a
// failed read, not an unproven escalation: it is held at elevated with a reason
// that says so, never classed unproven and never promoted to must_fix.
func TestAssessMustFix_UnreadTargetsAreHeldAtElevated(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{ID: "arn:aws:iam::111111111111:role/hopper", Type: "iam_role", Provider: asset.ProviderAWS,
		LastSeen: now, Metadata: map[string]string{"trust_entry": "service"}}
	f := finding.Finding{ID: "f", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15",
		ResourceID: seed.ID, ResourceType: "iam_role",
		Metadata: map[string]string{finding.EscalationKey: finding.EscalationUnknown, finding.EscalationTargetUnreadKey: "true"}}
	class, reason := assessMustFix(context.Background(), f, seed, fakeReach{hops: 2, ok: true}, fixedBlast(9), nil, nil, nil, now)
	require.Equal(t, MustFixElevated, class)
	require.Contains(t, reason, unreadEscalationDetail)
	require.True(t, ReasonLeavesEvidenceUnmeasured(reason, true), "a belief on it is proposed, not confirmed")

	// No reach and a measured blast below the bar: still at least elevated.
	class, _ = assessMustFix(context.Background(), f, asset.Asset{ID: seed.ID, Type: "ec2_instance", LastSeen: now}, nil, fixedBlast(1), nil, nil, nil, now)
	require.Equal(t, MustFixElevated, class)
}
