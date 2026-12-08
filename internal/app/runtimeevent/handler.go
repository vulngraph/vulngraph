package runtimeevent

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

// Deliverer is the service surface the handler calls.
type Deliverer interface {
	Deliver(ctx context.Context, p Principal, cluster string, body io.Reader) (Counts, error)
}

// Handler serves POST /api/runtime-events/{cluster}.
type Handler struct {
	svc Deliverer
}

func NewHandler(svc Deliverer) *Handler { return &Handler{svc: svc} }

// DeliverResponse reports what a delivery did.
type DeliverResponse struct {
	Accepted  int `json:"accepted"`
	Matched   int `json:"matched"`
	Unmatched int `json:"unmatched"`
	Ignored   int `json:"ignored"`
}

// PrincipalFromContext reads the API key RequireAuth attached. A session user
// yields a zero Principal, which MaySubmit refuses.
func PrincipalFromContext(ctx context.Context) Principal {
	k, ok := auth.APIKeyFromContext(ctx)
	if !ok {
		return Principal{}
	}
	return Principal{KeyID: k.ID, Scope: k.Scope, OwnerRole: string(k.OwnerRole)}
}

// Post takes a delivery of sensor events for the cluster named in the path.
func (h *Handler) Post(w http.ResponseWriter, r *http.Request) {
	counts, err := h.svc.Deliver(r.Context(), PrincipalFromContext(r.Context()), r.PathValue("cluster"), r.Body)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	if err := json.NewEncoder(w).Encode(DeliverResponse(counts)); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write response failed")
	}
}

// writeError maps a domain error onto its RFC 9457 response. An unknown
// cluster reads the same however it fails to match.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var limited *RateLimitError
	switch {
	case errors.Is(err, ErrTooLarge):
		errs.WriteHTTPErrorCtx(r.Context(), w, "request body exceeds the runtime-events limit", http.StatusRequestEntityTooLarge)
	case errors.Is(err, ErrForbidden):
		errs.WriteHTTPError(w, errs.Forbidden("a runtime_events-scoped API key is required"))
	case errors.Is(err, ErrInvalid):
		errs.WriteHTTPError(w, errs.InvalidInput(strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")))
	case errors.Is(err, ErrClusterNotFound):
		errs.WriteHTTPError(w, errs.NotFound("no live cluster with that name"))
	case errors.As(err, &limited):
		errs.WriteHTTPRateLimitError(r.Context(), w, limited.RetryAfterSeconds())
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("runtime events delivery failed")
		errs.WriteHTTPError(w, errs.Internal("failed to record runtime events"))
	}
}
