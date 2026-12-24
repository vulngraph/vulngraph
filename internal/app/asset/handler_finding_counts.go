package asset

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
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

type assetFindingCount struct {
	ID           string `json:"id"`
	FindingCount int    `json:"finding_count"`
	MaxScore     uint8  `json:"max_score"`
	RiskBand     string `json:"risk_band,omitempty"`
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
		for _, id := range ids {
			rk := risk[id]
			resp.Counts = append(resp.Counts, assetFindingCount{ID: id, FindingCount: rk.Count, MaxScore: rk.MaxScore, RiskBand: rk.Band})
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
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
