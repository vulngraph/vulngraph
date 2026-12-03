package enrich

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A bounded sample must give the same answer as the full open set even if
// the subject is one of its witnesses. The scorer saturates at four *other*
// techniques and must still count another finding with the subject's check.
func TestPeerWitnessesPreserveScoringAtTheBound(t *testing.T) {
	for _, distinct := range []int{1, 2, 4, 5, 50} {
		var peers []finding.Finding
		for i := range distinct {
			for j := range 5 {
				peers = append(peers, finding.Finding{ID: fmt.Sprintf("%d-%d", i, j), CheckID: fmt.Sprint(i), ResourceID: "r", Type: "ciem_privesc"})
			}
		}
		self := peers[0]
		phish := finding.Finding{ID: "dns", Source: "aws_guardduty", CheckID: "phish!DNS", ResourceID: "r"}
		peers = append(peers, phish, finding.Finding{ID: "corroborator", Type: "threat", CheckID: "Backdoor", ResourceID: "r"}, expo("r"))
		w := &peerWitnesses{}
		for _, p := range peers {
			w.add(p)
		}
		require.LessOrEqual(t, len(w.rows), 13)
		full := fakeFindings{all: peers}
		bounded := peerSnapshot{resources: map[string]*peerWitnesses{"r": w}}
		for _, subject := range []finding.Finding{self, phish} {
			for _, pair := range [][2]Source{
				{AttackPaths{full}, AttackPaths{bounded}},
				{ThreatFloor{Findings: full}, ThreatFloor{Findings: bounded}},
				{ToxicCombo{Findings: full}, ToxicCombo{Findings: bounded}},
			} {
				want, applied, err := pair[0].Evaluate(t.Context(), subject)
				require.NoError(t, err)
				got, ok, err := pair[1].Evaluate(t.Context(), subject)
				require.NoError(t, err)
				require.Equal(t, applied, ok)
				require.Equal(t, want, got)
			}
		}
	}
}
