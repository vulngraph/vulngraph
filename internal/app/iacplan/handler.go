package iacplan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Submitter is the service surface the handler calls.
type Submitter interface {
	Submit(ctx context.Context, p Principal, body io.Reader, failOn string) (Result, error)
}

// Handler serves PUT /api/iac/plan.
type Handler struct {
	svc Submitter
}

func NewHandler(svc Submitter) *Handler { return &Handler{svc: svc} }

// rateLimitRetrySeconds is the Retry-After for a key over its budget, and
// busyRetrySeconds for a request that found every plan slot in use.
const (
	rateLimitRetrySeconds = 60
	busyRetrySeconds      = 5
)

// FindingResponse is one violated check.
type FindingResponse struct {
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	AssetType   string `json:"asset_type"`
	Remediation string `json:"remediation"`
}

// PlanResponse is the judgement of one plan.
type PlanResponse struct {
	Findings  []FindingResponse `json:"findings"`
	Resources int               `json:"resources"`
	Evaluated int               `json:"checks_evaluated"`
	Unknown   int               `json:"checks_unknown"`
	FailOn    string            `json:"fail_on"`
	Failed    bool              `json:"failed"`
}

func toResponse(r Result) PlanResponse {
	out := PlanResponse{Findings: make([]FindingResponse, 0, len(r.Findings)), Resources: r.Resources,
		Evaluated: r.Evaluated, Unknown: r.Unknown, FailOn: r.FailOn, Failed: r.Failed}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, FindingResponse(f))
	}
	return out
}

// PrincipalFromContext reads the API key RequireAuth attached. A session user
// yields a Principal with only UserID set, which MaySubmit refuses.
func PrincipalFromContext(ctx context.Context) Principal {
	k, ok := auth.APIKeyFromContext(ctx)
	if !ok {
		u, _ := auth.UserFromContext(ctx)
		return Principal{UserID: u.ID}
	}
	return Principal{KeyID: k.ID, Scope: k.Scope, OwnerRole: string(k.OwnerRole)}
}

// Put judges the `terraform show -json` plan in the body.
func (h *Handler) Put(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Submit(r.Context(), PrincipalFromContext(r.Context()), r.Body, r.URL.Query().Get("fail_on"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(toResponse(res)); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write response failed")
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrTooLarge):
		errs.WriteHTTPErrorCtx(r.Context(), w, "request body exceeds the plan limit", http.StatusRequestEntityTooLarge)
	case errors.Is(err, ErrForbidden):
		errs.WriteHTTPError(w, errs.Forbidden("an iac-scoped API key is required"))
	case errors.Is(err, ErrInvalid):
		errs.WriteHTTPError(w, errs.InvalidInput(strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")))
	case errors.Is(err, ErrRateLimited):
		errs.WriteHTTPRateLimitError(r.Context(), w, rateLimitRetrySeconds)
	case errors.Is(err, ErrBusy):
		errs.WriteHTTPRateLimitError(r.Context(), w, busyRetrySeconds)
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("iac plan submit failed")
		errs.WriteHTTPError(w, errs.Internal("failed to judge the plan"))
	}
}
