package respond

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeRisk struct {
	byID map[string]asset.AssetRisk
	err  error
}

func (f fakeRisk) RiskByResource(context.Context, []string) (map[string]asset.AssetRisk, error) {
	return f.byID, f.err
}

// TopReachable and the graph scores are the finding rollup (max_score) for
// every walk, engine or ClickHouse; the stored base score never ranks them.
func TestSummarizeBlast_ReachableRiskIsTheFindingRollup(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{
		{ID: "seed"},
		{ID: "base-only", RiskScore: 80}, // no findings: a base score is not a risk
		{ID: "medium", RiskScore: 0},
		{ID: "worst", RiskScore: 10},
	}}
	cases := []struct {
		name      string
		r         RiskReader
		wantTop   []string
		wantKnown bool
	}{
		{"rollup read", fakeRisk{byID: map[string]asset.AssetRisk{"medium": {MaxScore: 50}, "worst": {MaxScore: 97}}}, []string{"worst", "medium"}, true},
		{"rollup failed", fakeRisk{err: errors.New("ch down")}, nil, false},
		{"no reader", nil, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc := NewReadService(fakeBlast{}, nil, nil)
			if c.r != nil {
				svc.WithRisk(c.r)
			}
			s := summarizeBlast(br, true, svc.reachRiskFor(context.Background(), br))
			assert.Equal(t, c.wantKnown, s.RiskKnown)
			var top []string
			for _, a := range s.TopReachable {
				top = append(top, a.ID)
			}
			assert.Equal(t, c.wantTop, top)
			require.Len(t, s.GraphAssets, 4)
			for _, a := range s.GraphAssets {
				if a.ID == "base-only" {
					assert.Zero(t, a.Score, "the stored base score is never shown as a score")
				}
			}
		})
	}
}
