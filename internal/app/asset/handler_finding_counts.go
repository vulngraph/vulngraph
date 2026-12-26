package asset

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxFindingCountIDs bounds one finding-count lookup: a graph result holds at
// most a few hundred nodes, and the id list is bound into one IN clause.
const maxFindingCountIDs = 1000

type findingCountsRequest struct {
	IDs []string `json:"ids"`
}

// findingCountsResponse answers every requested id. known=false means the
// finding rollup could not be read: the counts are then absent, never 0.
type findingCountsResponse struct {
	Known  bool                `json:"known"`
	Counts []assetFindingCount `json:"counts"`
}

// assetFindingCount is one id's rollup. RiskKnown false means the rollup is
// not the asset's risk (RiskUnmeasuredReason: a container image, whose
// findings are keyed to the packages it ships, or all-unscored findings):
// FindingCount and MaxScore are then 0 and must not be read as clean.
type assetFindingCount struct {
	ID                string `json:"id"`
	FindingCount      int    `json:"finding_count"`
	MaxScore          uint8  `json:"max_score"`
	RiskBand          string `json:"risk_band,omitempty"`
	RiskKnown         bool   `json:"risk_known"`
	RiskUnknownReason string `json:"risk_unknown_reason,omitempty"`
}

// FindingCounts returns the open-finding rollup for a set of asset ids, for a
// view that already holds the assets (a graph result's table). Route:
// POST /api/assets/finding-counts — POST only because the id list travels in
// the body; it reads and changes nothing.
func (h *Handler) FindingCounts(w http.ResponseWriter, r *http.Request) {
	var req findingCountsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with an ids array"))
		return
	}
	ids := dedupeIDs(req.IDs)
	if len(ids) > maxFindingCountIDs {
		errs.WriteHTTPError(w, errs.InvalidInput(fmt.Sprintf("at most %d ids per request", maxFindingCountIDs)))
		return
	}
	risk, known := h.riskFor(r.Context(), ids)
	resp := findingCountsResponse{Known: known, Counts: []assetFindingCount{}}
	if known {
		// The type decides whether an id's own rollup is its risk: an image's
		// is not, so without the types no count can be trusted.
		types, err := h.svc.TypesByIDs(r.Context(), ids)
		if err != nil {
			log.FromContext(r.Context()).Warn().Err(err).Msg("asset types unread; finding counts reported unknown")
			resp.Known = false
			writeJSON(r.Context(), w, http.StatusOK, resp)
			return
		}
		for _, id := range ids {
			resp.Counts = append(resp.Counts, findingCountOf(Asset{ID: id, Type: types[id]}, risk[id]))
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// findingCountOf is a's count, unknown (zeroed, with the reason) when its own
// rollup is not its risk.
func findingCountOf(a Asset, rk AssetRisk) assetFindingCount {
	if why := RiskUnmeasuredReason(a, rk); why != "" {
		return assetFindingCount{ID: a.ID, RiskUnknownReason: why}
	}
	return assetFindingCount{ID: a.ID, FindingCount: rk.Count, MaxScore: rk.MaxScore, RiskBand: rk.Band, RiskKnown: true}
}

// dedupeIDs drops empty and repeated ids, keeping first-seen order.
func dedupeIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
