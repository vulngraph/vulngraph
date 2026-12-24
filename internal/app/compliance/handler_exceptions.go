package compliance

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ExceptionResponse is one intended exception on the wire.
type ExceptionResponse struct {
	ControlID  string    `json:"control_id"`
	ResourceID string    `json:"resource_id"`
	Reason     string    `json:"reason"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func exceptionResponse(e Exception) ExceptionResponse {
	return ExceptionResponse(e)
}

// markIntendedRequest requires an explicit reason and expiry: the API never
// invents either, so every exception says why and when it lapses.
type markIntendedRequest struct {
	ControlID  string    `json:"control_id"`
	ResourceID string    `json:"resource_id"`
	Reason     string    `json:"reason"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// MarkIntended records that a resource is intentionally out of a control's
// requirement. Route: POST /api/compliance/exceptions (admin, signed-in
// session only: gated by the router). The actor comes from the session.
func (h *Handler) MarkIntended(w http.ResponseWriter, r *http.Request) {
	var req markIntendedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with control_id, resource_id, reason and expires_at (RFC 3339)"))
		return
	}
	e, err := h.svc.MarkIntended(r.Context(), req.ControlID, req.ResourceID, req.Reason, sessionActor(r), req.ExpiresAt)
	if err != nil {
		writeExceptionError(w, r, err, "mark intended failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(exceptionResponse(e)); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write response failed")
	}
}

// RevokeIntended removes an exception. Route: DELETE
// /api/compliance/exceptions?control_id=…&resource_id=… (admin, signed-in
// session only). Query parameters, because a resource ID (an ARN) is no path
// segment.
func (h *Handler) RevokeIntended(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	err := h.svc.RevokeIntended(r.Context(), q.Get("control_id"), q.Get("resource_id"))
	if err != nil {
		writeExceptionError(w, r, err, "revoke intended failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeExceptionError(w http.ResponseWriter, r *http.Request, err error, msg string) {
	switch {
	case errors.Is(err, ErrUnknownControl):
		errs.WriteHTTPError(w, errs.InvalidInput("unknown control_id"))
	case errors.Is(err, ErrMissingResource):
		errs.WriteHTTPError(w, errs.InvalidInput("resource_id is required"))
	case errors.Is(err, ErrMissingReason):
		errs.WriteHTTPError(w, errs.InvalidInput("a reason is required to mark a resource intended"))
	case errors.Is(err, suppress.ErrMissingExpiry):
		errs.WriteHTTPError(w, errs.InvalidInput("expires_at is required: every exception must expire"))
	case errors.Is(err, suppress.ErrExpiryInPast):
		errs.WriteHTTPError(w, errs.InvalidInput("expires_at must be in the future"))
	case errors.Is(err, suppress.ErrExpiryTooFar):
		errs.WriteHTTPError(w, errs.InvalidInput("expires_at may be at most 365 days away"))
	case errors.Is(err, ErrResourceNotFailing):
		errs.WriteHTTPError(w, errs.Conflict("the control does not fail on that resource now; only a failing resource can be marked intended"))
	case errors.Is(err, ErrExceptionNotFound):
		errs.WriteHTTPError(w, errs.NotFound("no exception for that control and resource"))
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg(msg)
		errs.WriteHTTPError(w, errs.Internal("failed to change the exception"))
	}
}

// sessionActor names the signed-in person.
func sessionActor(r *http.Request) string {
	if u, ok := auth.UserFromContext(r.Context()); ok {
		if u.Email != "" {
			return u.Email
		}
		return u.ID
	}
	return ""
}
