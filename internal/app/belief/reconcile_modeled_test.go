package belief

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The live shape: a deterministic must_fix whose reason is a modeled internet
// path ("no confirmation of direct public access" in the narrative) was
// stamped CRITICAL, CONFIRMED, confidence high. Deterministic says how the
// verdict was formed; confirmed must say the decisive evidence was observed.
func TestReconcile_ModeledPathIsNotConfirmed(t *testing.T) {
	now := time.Unix(0, 0)
	const modeled = "modeled internet path (weighted distance 2) to this principal through its trust relationships · active privilege-escalation path · blast radius 9"
	tests := []struct {
		name           string
		in             SeverityInputs
		wantSev        finding.Severity
		wantStatus     string
		wantConfidence string
	}{
		{"must_fix on a modeled path (live)", SeverityInputs{Score: 30, Band: "monitor", MustFixClass: "must_fix", MustFixReason: modeled},
			finding.SeverityCritical, StatusProposed, ConfidenceMedium},
		{"elevated on a modeled path", SeverityInputs{Score: 70, Band: "high", MustFixClass: "elevated", MustFixReason: "vulnerable package deployed to a workload with a modeled internet path (supply-chain lineage)"},
			finding.SeverityHigh, StatusProposed, ConfidenceMedium},
		{"must_fix on a modeled path with KEV", SeverityInputs{Score: 95, Band: "page", MustFixClass: "must_fix", MustFixReason: modeled, PageFloor: true},
			finding.SeverityCritical, StatusConfirmed, ConfidenceHigh},
		{"must_fix on an observed leaked credential", SeverityInputs{Score: 90, Band: "page", MustFixClass: "must_fix", MustFixReason: "live credential leaked in a public repository"},
			finding.SeverityCritical, StatusConfirmed, ConfidenceHigh},
		{"controlled by an observed control", SeverityInputs{Score: 92, Band: "page", MustFixClass: "controlled", MustFixReason: "MFA required to assume"},
			finding.SeverityLow, StatusConfirmed, ConfidenceHigh},
		{"routine, score-derived", SeverityInputs{Score: 40, Band: "pipeline", MustFixClass: "routine", MustFixReason: "no urgency evidence"},
			finding.SeverityMedium, StatusConfirmed, ConfidenceHigh},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.FindingID, tc.in.ResourceID = "f", "r"
			b := Reconcile(tc.in, now)
			require.NoError(t, b.Validate())
			require.Equal(t, ProvenanceDeterministic, b.Provenance)
			require.Equal(t, tc.wantSev, b.Severity)
			require.Equal(t, tc.wantStatus, b.Status)
			require.Equal(t, tc.wantConfidence, b.Confidence)
			if tc.wantStatus == StatusProposed {
				require.Contains(t, b.Claim, "modeled")
			}
		})
	}
}
