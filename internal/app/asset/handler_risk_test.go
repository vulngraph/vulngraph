package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubRisk struct {
	byID map[string]AssetRisk
	err  error
}

func (s stubRisk) RiskByResource(context.Context, []string) (map[string]AssetRisk, error) {
	return s.byID, s.err
}

func (s stubRisk) RiskiestResources(context.Context, int) ([]RankedRisk, error) { return nil, s.err }

// An asset's risk on the wire is its finding rollup. The stored RiskScore is
// the graph's severity floor (0 below high), served as graph_base_score, never
// as a risk_score beside a real max_score; a failed rollup is risk_known=false.
func TestGet_RiskIsTheFindingRollup(t *testing.T) {
	fr := newFakeRepo()
	// An internet-facing instance whose worst finding is medium: floor 0, risk 50.
	fr.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance", RiskScore: 0}
	scored := map[string]AssetRisk{"i-1": {Count: 3, MaxScore: 50, Band: "medium"}}

	for _, tc := range []struct {
		name      string
		risk      RiskProvider
		wantKnown bool
		wantMax   float64
		wantCount float64
	}{
		{"rollup read", stubRisk{byID: scored}, true, 50, 3},
		{"no findings", stubRisk{byID: map[string]AssetRisk{}}, true, 0, 0},
		{"rollup failed", stubRisk{err: errors.New("ch down")}, false, 0, 0},
		{"no provider", nil, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/assets/i-1", nil)
			req.SetPathValue("id", "i-1")
			rec := httptest.NewRecorder()
			NewHandler(NewService(fr), tc.risk).Get(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			var got map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			require.NotContains(t, got, "risk_score", "a severity floor must not read as the asset's risk")
			require.EqualValues(t, 0, got["graph_base_score"])
			require.Equal(t, tc.wantKnown, got["risk_known"], "never omitted: false is the load-bearing value")
			require.EqualValues(t, tc.wantMax, got["max_score"])
			require.EqualValues(t, tc.wantCount, got["finding_count"])
		})
	}
}
