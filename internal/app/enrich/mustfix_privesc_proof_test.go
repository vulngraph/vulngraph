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
// privilege tier. Unknown is weighed (elevated, never routine) but not promoted
// to must_fix; only a disproven escalation drops the urgency; a finding the old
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
		{"assume-chain to an unread target (live)", privesc("aws-privesc-15", finding.EscalationUnknown), MustFixElevated, unknownEscalationDetail},
		{"assume-chain disproven", privesc("aws-privesc-15", finding.EscalationDisproven), MustFixRoutine, disprovenPrivescReason},
		{"assume-chain to a known admin", privesc("aws-privesc-15", finding.EscalationProven), MustFix, "active privilege-escalation path"},
		{"written before the verdict existed", privesc("aws-privesc-15", ""), MustFix, "active privilege-escalation path"},
		{"grant-writing technique", privesc("aws-privesc-06", finding.EscalationProven), MustFix, "active privilege-escalation path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := assessMustFix(context.Background(), tc.f, seed, fakeReach{hops: 2, ok: true}, fixedBlast(9), nil, nil, nil, now)
			require.Equal(t, tc.wantClass, class)
			require.Contains(t, reason, tc.wantReason)
		})
	}

	t.Run("unknown with no reach or blast is never routine for being unknown", func(t *testing.T) {
		class, reason := assessMustFix(context.Background(), privesc("aws-privesc-15", finding.EscalationUnknown), seed, nil, nil, nil, nil, nil, now)
		require.Equal(t, MustFixRoutine, class)
		require.NotEqual(t, disprovenPrivescReason, reason, "unknown is weighed as the earlier path, not as disproven")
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
		{"disproven", ciemF(finding.EscalationDisproven), finding.EscalationDisproven},
		{"unknown", ciemF(finding.EscalationUnknown), finding.EscalationUnknown},
		{"no stamp reads as before", ciemF(""), finding.EscalationProven},
		{"non-CIEM privesc producer", finding.Finding{Type: "k8s_rbac", CheckID: "k8s-rbac-privesc-escalate", Metadata: map[string]string{finding.EscalationKey: finding.EscalationDisproven}}, finding.EscalationProven},
		{"not privesc", finding.Finding{Type: "ciem_privesc", CheckID: "aws-s3-public"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, privescEscalation(tc.f))
		})
	}
}
