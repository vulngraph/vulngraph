package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeEPSS struct {
	scores map[string]float64
	loaded bool
}

func (f fakeEPSS) Score(cve string) (float64, bool) { s, ok := f.scores[cve]; return s, ok }
func (f fakeEPSS) Loaded() bool                     { return f.loaded }

func TestBuildContextPack_EPSSKnownOnlyFromALoadedScore(t *testing.T) {
	tests := []struct {
		name      string
		scorer    EPSSScorer
		wantKnown bool
		wantScore float64
	}{
		{"loaded and scored", fakeEPSS{scores: map[string]float64{"CVE-2024-1": 0.97}, loaded: true}, true, 0.97},
		{"catalog not loaded", fakeEPSS{scores: map[string]float64{"CVE-2024-1": 0.97}, loaded: false}, false, 0},
		{"cve absent from loaded catalog", fakeEPSS{scores: map[string]float64{}, loaded: true}, false, 0},
		{"no provider wired", nil, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := packSvc()
			if tc.scorer != nil {
				svc.WithEPSS(tc.scorer)
			}
			pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", CheckID: "CVE-2024-1"}, asset.BlastRadius{}, true, nil, false)
			require.NotNil(t, pack.CVE)
			require.Equal(t, tc.wantKnown, pack.CVE.EPSSKnown)
			require.InDelta(t, tc.wantScore, pack.CVE.EPSS, 1e-9)
			if !tc.wantKnown {
				require.Empty(t, pack.CVE.EPSSBand, "an unknown score has no band")
			}
		})
	}
}
