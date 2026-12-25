package respond

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/policy"
)

type safetyPeers []finding.Finding

func (p safetyPeers) List(context.Context, finding.Filter) ([]finding.Finding, error) { return p, nil }

func TestDecideDestructiveSafetyUsesExposureCoverage(t *testing.T) {
	f := finding.Finding{ID: "finding-1", ResourceID: "dev-workload", ResourceType: "k8s_deployment"}
	seed := asset.Asset{ID: f.ResourceID, Type: f.ResourceType, Tags: map[string]string{"env": "dev"}, DiscoveredAt: provNow.Add(-90 * 24 * time.Hour), LastSeen: provNow.Add(-60 * 24 * time.Hour)}
	// Without another risk signal this stale dev asset, with measured zero
	// dependents, would otherwise be eligible for the safe band.
	tests := []struct {
		name   string
		peers  Peers
		action ActionClass
		denied bool
		want   string
	}{
		{"missing reader", nil, ClassDestroy, false, SafetyRisky},
		{"read failed", erroringPeers{err: context.DeadlineExceeded}, ClassIsolate, false, SafetyRisky},
		{"full page", make(safetyPeers, finding.DefaultLimit), ClassDestroy, false, SafetyRisky},
		{"pattern denied", erroringPeers{err: context.DeadlineExceeded}, ClassDestroy, true, SafetyRisky},
		{"complete peer findings", safetyPeers{}, ClassDestroy, false, SafetySafe},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			audit := &fakeAudit{}
			cache := newFakeCache()
			s := NewService(fakeReasoner{plan: Plan{ActionClass: tc.action, Summary: "change workload", Rationale: testRationale}}, fakeGate{decision: policy.Decision{NeedsApproval: true}}, fakeConfidence{band: memory.BandHigh}, fakeBlastRadius{br: asset.BlastRadius{Assets: []asset.Asset{seed}}}, audit, cache, tc.peers, fakeLineage{})
			s.now = func() time.Time { return provNow }
			if tc.denied {
				s.WithPatternVerdicts(&fakePatternVerdicts{found: true, verdict: patternVerdictDenied, decidedAt: provNow})
			}
			d, err := s.Decide(t.Context(), f)
			require.NoError(t, err)
			require.Equal(t, tc.want, d.SafetyBand)
			require.Equal(t, tc.want, cache.entries[f.ID].SafetyBand)
			require.Len(t, audit.events, 1)
			var details struct {
				SafetyBand string `json:"safety_band"`
			}
			require.NoError(t, json.Unmarshal([]byte(audit.events[0].Details), &details))
			require.Equal(t, tc.want, details.SafetyBand)
			if tc.denied {
				require.Equal(t, OutcomeSuppressedByVerdict, d.Outcome)
			}
			if tc.want != SafetyRisky {
				return
			}
			// A cached plan written under the old rule can have exactly today's
			// fingerprint and outcome, but still carry "safe" into the governance queue.
			old := cache.entries[f.ID]
			old.SafetyBand = SafetySafe
			cache.entries[f.ID] = old
			s.reasoner = fakeReasoner{err: context.Canceled} // repair uses the existing plan
			s.now = func() time.Time { return provNow.Add(time.Minute) }
			repaired, err := s.Decide(t.Context(), f)
			require.NoError(t, err)
			require.Equal(t, tc.want, repaired.SafetyBand)
			require.Equal(t, tc.want, cache.entries[f.ID].SafetyBand)
			require.Equal(t, old.DecidedAt, cache.entries[f.ID].DecidedAt)
			require.Len(t, audit.events, 2)
			require.NoError(t, json.Unmarshal([]byte(audit.events[1].Details), &details))
			require.Equal(t, tc.want, details.SafetyBand)
			_, err = s.Decide(t.Context(), f)
			require.NoError(t, err)
			require.Len(t, audit.events, 2, "the corrected repeat is deduplicated")
		})
	}
}
