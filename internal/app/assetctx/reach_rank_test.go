package assetctx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeRisk struct {
	byID map[string]asset.AssetRisk
	err  error
}

func (f fakeRisk) RiskByResource(_ context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]asset.AssetRisk{}
	for _, id := range ids {
		if r, ok := f.byID[id]; ok {
			out[id] = r
		}
	}
	return out, nil
}

// Reachable assets rank by their worst finding (max_score), never by the
// stored graph base score; an unread rollup lists them unranked with no score.
func TestRankReachable(t *testing.T) {
	// base is the stored graph base score, high on the asset with no findings.
	reach := []asset.Asset{
		{ID: "base-high", RiskScore: 80},
		{ID: "medium", RiskScore: 0},
		{ID: "worst", RiskScore: 0},
	}
	risk := fakeRisk{byID: map[string]asset.AssetRisk{"medium": {MaxScore: 50}, "worst": {MaxScore: 97}}}
	many := make([]asset.Asset, 30)
	for i := range many {
		many[i] = asset.Asset{ID: fmt.Sprintf("a%02d", i)}
	}
	cases := []struct {
		name      string
		r         RiskReader
		in        []asset.Asset
		limit     int
		wantIDs   []string
		wantKnown bool
		wantCut   bool
	}{
		{"ranked by max_score", risk, reach, 0, []string{"worst", "medium", "base-high"}, true, false},
		{"bounded", risk, reach, 2, []string{"worst", "medium"}, true, true},
		{"rollup failed: walk order", fakeRisk{err: errors.New("ch down")}, reach, 0, []string{"base-high", "medium", "worst"}, false, false},
		{"no reader: walk order", nil, reach, 0, []string{"base-high", "medium", "worst"}, false, false},
		{"ties keep the walk order", risk, many[:3], 0, []string{"a00", "a01", "a02"}, true, false},
		{"none", risk, nil, 0, []string{}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rows, known, cut := RankReachable(context.Background(), c.r, c.in, c.limit)
			require.Equal(t, c.wantKnown, known)
			require.Equal(t, c.wantCut, cut)
			ids := make([]string, len(rows))
			for i, r := range rows {
				ids[i] = r.ID
				if known {
					require.NotNil(t, r.MaxScore)
				} else {
					require.Nil(t, r.MaxScore, "an unread rollup carries no score")
				}
			}
			require.Equal(t, c.wantIDs, ids)
		})
	}
}
