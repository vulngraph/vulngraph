package compliance

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ResourcePageResponse is one page of a failing check's resources on the wire.
type ResourcePageResponse struct {
	ControlID  string                    `json:"control_id"`
	Check      FailingCheckResponse      `json:"check"`
	Items      []ResourceFindingResponse `json:"items"`
	NextCursor string                    `json:"next_cursor,omitempty"`
}

// ResourceFindingResponse is one failing resource on the wire.
type ResourceFindingResponse struct {
	FindingID       string                 `json:"finding_id"`
	Title           string                 `json:"title"`
	Severity        string                 `json:"severity"`
	Score           uint8                  `json:"score"`
	ScoreKnown      bool                   `json:"score_known"`
	ScoreBand       string                 `json:"score_band"`
	MustFixClass    string                 `json:"must_fix_class"`
	MustFixReason   string                 `json:"must_fix_reason"`
	KnownExploited  bool                   `json:"known_exploited"`
	ResourceID      string                 `json:"resource_id"`
	ResourceName    string                 `json:"resource_name"`
	ResourceType    string                 `json:"resource_type"`
	AccountID       string                 `json:"account_id"`
	AssetKnown      bool                   `json:"asset_known"`
	Region          string                 `json:"region"`
	Environment     string                 `json:"environment"`
	OwnerTeam       string                 `json:"owner_team"`
	OwnerSource     string                 `json:"owner_source"`
	OwnerConfidence string                 `json:"owner_confidence"`
	Evidence        []EvidenceItemResponse `json:"evidence"`
	Description     string                 `json:"description"`
	Remediation     string                 `json:"remediation"`
	FixTarget       string                 `json:"fix_target"`
	FixInCode       bool                   `json:"fix_in_code"`
	Intended        *ExceptionResponse     `json:"intended"`
}

// EvidenceItemResponse is one fact about why a resource fails.
type EvidenceItemResponse struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

// NewResourcePageResponse shapes a drill-down page as REST and MCP return it;
// showCreators fills who made each exception, for a signed-in session only.
func NewResourcePageResponse(p ResourcePage, showCreators bool) ResourcePageResponse {
	out := ResourcePageResponse{ControlID: p.ControlID, NextCursor: p.NextCursor,
		Check: failingCheckResponses([]FailingCheck{p.Check})[0], Items: make([]ResourceFindingResponse, 0, len(p.Items))}
	for _, rf := range p.Items {
		ev := make([]EvidenceItemResponse, 0, len(rf.Evidence))
		for _, e := range rf.Evidence {
			ev = append(ev, EvidenceItemResponse(e))
		}
		r := ResourceFindingResponse{
			FindingID: rf.FindingID, Title: rf.Title, Severity: rf.Severity, Score: rf.Score, ScoreKnown: rf.ScoreKnown, ScoreBand: rf.ScoreBand,
			MustFixClass: rf.MustFixClass, MustFixReason: rf.MustFixReason, KnownExploited: rf.KnownExploited,
			ResourceID: rf.ResourceID, ResourceName: rf.ResourceName, ResourceType: rf.ResourceType,
			AccountID: rf.AccountID, AssetKnown: rf.AssetKnown, Region: rf.Region, Environment: rf.Environment,
			OwnerTeam: rf.OwnerTeam, OwnerSource: rf.OwnerSource, OwnerConfidence: rf.OwnerConfidence,
			Evidence: ev, Description: rf.Description, Remediation: rf.Remediation,
			FixTarget: rf.FixTarget, FixInCode: rf.FixInCode,
		}
		if rf.Intended != nil {
			e := exceptionResponse(*rf.Intended, showCreators)
			r.Intended = &e
		}
		out.Items = append(out.Items, r)
	}
	return out
}

// ControlResources returns one page of a failing check's resources, most
// urgent first, with evidence, fix, owner and any intended exception. Route:
// GET /api/compliance/controls/{id}/resources?check_id=…&limit=…&cursor=…
func (h *Handler) ControlResources(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			errs.WriteHTTPError(w, errs.InvalidInput("limit must be 1-100"))
			return
		}
		limit = n
	}
	page, err := h.svc.ControlResources(r.Context(), r.PathValue("id"), q.Get("check_id"), q.Get("cursor"), limit)
	switch {
	case errors.Is(err, ErrUnknownControl):
		errs.WriteHTTPError(w, errs.NotFound("compliance control not found"))
		return
	case errors.Is(err, ErrCheckNotInControl):
		errs.WriteHTTPError(w, errs.InvalidInput("check_id must be one of the control's checks"))
		return
	case writePageError(w, err):
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("compliance control resources failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read the control's resources"))
		return
	}
	writeJSON(w, r, NewResourcePageResponse(page, showCreators(r.Context())))
}
