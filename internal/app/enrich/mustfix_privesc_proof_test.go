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
// privilege tier, so the path is a candidate, not a proven escalation, and it
// must not promote to must_fix as an "active privilege-escalation path".
func TestAssessMustFix_OnlyAProvenEscalationIsExploitable(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{
		ID: "arn:aws:iam::111111111111:role/staging-web", Type: "iam_role", Provider: asset.ProviderAWS,
		LastSeen: now, Metadata: map[string]string{"trust_entry": "service"},
	}
	privesc := func(checkID string, meta map[string]string) finding.Finding {
		return finding.Finding{
			ID: "f", Source: "cspm", Type: "ciem_privesc", CheckID: checkID,
			ResourceID: seed.ID, ResourceType: "iam_role", Metadata: meta,
		}
	}
	unproven := map[string]string{finding.EscalationKey: finding.EscalationUnproven}
	proven := map[string]string{finding.EscalationKey: finding.EscalationProven}
	tests := []struct {
		name       string
		f          finding.Finding
		wantClass  string
		wantReason string
	}{
		{"assume-chain to an unknown-tier target (live)", privesc("aws-privesc-15", unproven), MustFixRoutine, unprovenPrivescReason},
		{"CIEM finding with no escalation stamp is unknown", privesc("aws-privesc-15", nil), MustFixRoutine, unprovenPrivescReason},
		{"assume-chain to a known admin target", privesc("aws-privesc-15", proven), MustFix, ""},
		{"grant-writing technique", privesc("aws-privesc-06", proven), MustFix, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := assessMustFix(context.Background(), tc.f, seed, fakeReach{hops: 2, ok: true}, fixedBlast(9), nil, nil, nil, now)
			require.Equal(t, tc.wantClass, class)
			if tc.wantReason != "" {
				require.Equal(t, tc.wantReason, reason)
			} else {
				require.Contains(t, reason, "active privilege-escalation path")
			}
		})
	}
}

func TestIsProvenPrivesc(t *testing.T) {
	tests := []struct {
		name string
		f    finding.Finding
		want bool
	}{
		{"proven CIEM path", finding.Finding{Type: "ciem_privesc", CheckID: "aws-privesc-15", Metadata: map[string]string{finding.EscalationKey: finding.EscalationProven}}, true},
		{"unproven CIEM path", finding.Finding{Type: "ciem_privesc", CheckID: "aws-privesc-15", Metadata: map[string]string{finding.EscalationKey: finding.EscalationUnproven}}, false},
		{"unstamped CIEM path", finding.Finding{Type: "ciem_privesc", CheckID: "aws-privesc-04"}, false},
		{"non-CIEM privesc producer", finding.Finding{Type: "k8s_rbac", CheckID: "k8s-rbac-privesc-escalate"}, true},
		{"not privesc", finding.Finding{Type: "ciem_privesc", CheckID: "aws-s3-public", Metadata: map[string]string{finding.EscalationKey: finding.EscalationProven}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, isProvenPrivesc(tc.f))
		})
	}
}
