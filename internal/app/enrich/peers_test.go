package enrich

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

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

func TestPreparedPeerInputsReuseEvidenceAndDistinguishFailure(t *testing.T) {
	f := finding.Finding{ID: "dns", Source: "aws_guardduty", CheckID: "Backdoor!DNS", ResourceID: "a"}
	peer := finding.Finding{ID: "peer", Type: "threat", CheckID: "Backdoor", ResourceID: "a"}
	w := &peerWitnesses{}
	var readErr error
	n := 0
	s := &Service{timeout: time.Second, readPeers: func(_ context.Context, ids []string) (map[string]*peerWitnesses, error) {
		n++
		require.Equal(t, []string{"a"}, ids)
		// Each read materializes its own snapshot.
		row := *w
		return map[string]*peerWitnesses{"a": &row}, readErr
	}}
	rows := []finding.Finding{f, {ID: "other", ResourceID: "a"}}
	bound, before := s.PreparePeerScoring(t.Context(), rows)
	w.add(peer)
	_, after := s.PreparePeerScoring(t.Context(), rows)
	require.NotEqual(t, before[f.ID], after[f.ID], "independent corroboration")
	require.Equal(t, before["other"], after["other"], "other subject does not consume corroboration")
	sources := bound.(*Service).scoringSources(t.Context(), rows)
	require.Len(t, sources, 3)
	for _, source := range sources {
		if source.Name() == "threat_floor" {
			factor, ok, err := source.Evaluate(t.Context(), f)
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, ThresholdHigh, factor.Ceiling)
		}
	}
	require.Equal(t, 2, n, "prepared scorer must not refetch")
	readErr = errors.New("unavailable")
	_, failed := s.PreparePeerScoring(t.Context(), rows)
	require.NotEqual(t, before[f.ID], failed[f.ID])
	require.NotEqual(t, after[f.ID], failed[f.ID])
}

func TestPeerCheckPageSharesResourcesAcrossCachePartitions(t *testing.T) {
	var sizes []int
	s := &Service{timeout: time.Second, readPeers: func(_ context.Context, ids []string) (map[string]*peerWitnesses, error) {
		sizes = append(sizes, len(ids))
		return nil, nil
	}}
	rows := make([]finding.EnrichmentCheck, 5*finding.EnrichmentCheckLimit)
	for i := range rows {
		rows[i] = finding.EnrichmentCheck{ID: fmt.Sprint(i), ResourceID: fmt.Sprint(i % (finding.EnrichmentCheckLimit + 1))}
	}
	got := s.PeerInputsForChecks(t.Context(), rows)
	require.Len(t, got, len(rows))
	require.Equal(t, []int{finding.EnrichmentCheckLimit, 1}, sizes)
	for _, input := range got {
		require.Equal(t, "0/false/false/false", input)
	}
}
