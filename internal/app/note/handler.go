package note

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type noteResponse struct {
	ID          string     `json:"id"`
	SubjectKind string     `json:"subject_kind"`
	SubjectID   string     `json:"subject_id"`
	Body        string     `json:"body"`
	Author      string     `json:"author"`
	AuthorKind  string     `json:"author_kind"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	ConfirmedBy string     `json:"confirmed_by"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
}

// addRequest requires an explicit expiry: the API never invents one.
type addRequest struct {
	SubjectKind string    `json:"subject_kind"`
	SubjectID   string    `json:"subject_id"`
	Body        string    `json:"body"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// List returns a subject's unexpired notes, newest first. Any signed-in user.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	notes, err := h.svc.ForSubject(r.Context(), q.Get("subject_kind"), q.Get("subject_id"))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list notes failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list notes"))
		return
	}
	out := make([]noteResponse, len(notes))
	for i, n := range notes {
		out[i] = toResponse(n)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// Add attaches a note to an asset or a finding. Admin-only (gated by the
// router). The author is taken from the session, never the request body. On an
// API key the note is stored proposed and may last at most 30 days.
func (h *Handler) Add(w http.ResponseWriter, r *http.Request) {
	var req addRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with subject_kind, subject_id, body and expires_at (RFC 3339)"))
		return
	}
	n, err := h.svc.Add(r.Context(), NewNote{
		SubjectKind: req.SubjectKind, SubjectID: req.SubjectID, Body: req.Body,
		Author: actor(r), ExpiresAt: req.ExpiresAt,
	})
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("add note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to add note"))
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, toResponse(n))
}

// Confirm marks a proposed note as vouched for by the signed-in admin.
// Session-only: the router refuses an API key (and audits it); the service
// refuses one too.
func (h *Handler) Confirm(w http.ResponseWriter, r *http.Request) {
	n, err := h.svc.Confirm(r.Context(), r.PathValue("id"), actor(r))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("confirm note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to confirm note"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, toResponse(n))
}

// Delete removes a note. Admin-only and session-only: the router refuses an API
// key, so an agent cannot remove a person's note.
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	err := h.svc.Delete(r.Context(), r.PathValue("id"), actor(r))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("delete note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to delete note"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeInputError maps a domain error the caller can act on to its RFC 9457
// response and reports whether it wrote one.
func writeInputError(w http.ResponseWriter, err error) bool {
	var out error
	switch {
	case err == nil:
		return false
	case errors.Is(err, ErrNotFound):
		out = errs.NotFound("note not found")
	case errors.Is(err, ErrNeedsPerson):
		out = errs.Forbidden("a note can only be confirmed or deleted from a signed-in session, not an API key")
	case errors.Is(err, ErrTooManyNotes):
		out = errs.Conflict("this subject already has the maximum of 20 notes; delete one or wait for one to expire")
	case errors.Is(err, ErrTooManyAgentNotes):
		out = errs.Conflict("agents already have the maximum of 5000 unexpired notes; delete some or wait for them to expire")
	case errors.Is(err, ErrInvalidSubjectKind):
		out = errs.InvalidInput("subject_kind must be asset or finding")
	case errors.Is(err, ErrMissingSubjectID):
		out = errs.InvalidInput("subject_id is required")
	case errors.Is(err, ErrSubjectIDTooLong):
		out = errs.InvalidInput("subject_id may be at most 512 bytes")
	case errors.Is(err, ErrInvalidText):
		out = errs.InvalidInput("subject_id and body must be valid UTF-8 without NUL bytes")
	case errors.Is(err, ErrEmptyBody):
		out = errs.InvalidInput("body is required")
	case errors.Is(err, ErrBodyTooLong):
		out = errs.InvalidInput("body may be at most 2000 characters")
	case errors.Is(err, ErrMissingExpiry):
		out = errs.InvalidInput("expires_at is required: every note must expire")
	case errors.Is(err, ErrExpiryInPast):
		out = errs.InvalidInput("expires_at must be in the future")
	case errors.Is(err, ErrExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 365 days away")
	case errors.Is(err, ErrAgentExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 30 days away on an API key")
	default:
		return false
	}
	errs.WriteHTTPError(w, out)
	return true
}

// actor identifies who performed the request, from the session.
func actor(r *http.Request) string {
	if u, ok := auth.UserFromContext(r.Context()); ok {
		if u.Email != "" {
			return u.Email
		}
		return u.ID
	}
	return ""
}

func toResponse(n Note) noteResponse {
	resp := noteResponse{
		ID: n.ID, SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Body: n.Body,
		Author: n.Author, AuthorKind: n.AuthorKind, Status: n.Status,
		CreatedAt: n.CreatedAt, ExpiresAt: n.ExpiresAt, ConfirmedBy: n.ConfirmedBy,
	}
	if !n.ConfirmedAt.IsZero() {
		at := n.ConfirmedAt
		resp.ConfirmedAt = &at
	}
	return resp
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
