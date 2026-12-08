package runtimeevent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Expecter is the service surface the expected-mark routes call.
// *ExpectService implements it.
type Expecter interface {
	Set(ctx context.Context, in NewExpectation) (Expectation, error)
	Confirm(ctx context.Context, assetID, source, rule, by string, reviewed time.Time) (Expectation, error)
	Clear(ctx context.Context, assetID, source, rule string) error
}

// WithExpectations wires the expected-mark routes' service.
func (h *Handler) WithExpectations(e Expecter) *Handler {
	h.expect = e
	return h
}

// ExpectedResponse is one expected mark.
type ExpectedResponse struct {
	AssetID string `json:"asset_id"`
	Source  string `json:"source"`
	Rule    string `json:"rule"`
	ExpectedView
}

// expectRequest names the rule; Reason and ExpiresAt are read only by Set. The
// API never invents an expiry.
type expectRequest struct {
	Source    string    `json:"source"`
	Rule      string    `json:"rule"`
	Reviewed  time.Time `json:"set_at"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ExpectedResponseOf is the surfaced shape of a mark, for the routes and the MCP tool.
func ExpectedResponseOf(e Expectation) ExpectedResponse {
	return ExpectedResponse{AssetID: e.AssetID, Source: e.Source, Rule: e.Rule, ExpectedView: *expectedView(&e)}
}

// SetExpected serves PUT /api/assets/{id}/runtime-events/expected. Admin-only,
// gated by the router. The author comes from the session. On an API key the
// mark is stored proposed and may last at most 30 days.
func (h *Handler) SetExpected(w http.ResponseWriter, r *http.Request) {
	var req expectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with source, rule, reason and expires_at (RFC 3339)"))
		return
	}
	saved, err := h.expect.Set(r.Context(), NewExpectation{
		AssetID: r.PathValue("id"), Source: req.Source, Rule: req.Rule, Reason: req.Reason,
		SetBy: actor(r), ExpiresAt: req.ExpiresAt,
	})
	if writeExpectError(w, r, "set expected mark", err) {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ExpectedResponseOf(saved))
}

// ConfirmExpected serves POST /api/assets/{id}/runtime-events/expected/confirm.
// Session-only: the router refuses an API key, and the service refuses one too.
func (h *Handler) ConfirmExpected(w http.ResponseWriter, r *http.Request) {
	var req expectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with source and rule"))
		return
	}
	if req.Reviewed.IsZero() {
		errs.WriteHTTPError(w, errs.InvalidInput("set_at of the reviewed proposal is required"))
		return
	}
	saved, err := h.expect.Confirm(r.Context(), r.PathValue("id"), req.Source, req.Rule, actor(r), req.Reviewed)
	if writeExpectError(w, r, "confirm expected mark", err) {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ExpectedResponseOf(saved))
}

// ClearExpected serves DELETE /api/assets/{id}/runtime-events/expected with
// source and rule query parameters. Session-only, so an agent cannot remove a
// person's judgement.
func (h *Handler) ClearExpected(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	err := h.expect.Clear(r.Context(), r.PathValue("id"), q.Get("source"), q.Get("rule"))
	if writeExpectError(w, r, "clear expected mark", err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeExpectError maps a domain error to its RFC 9457 response and reports
// whether err was non-nil.
func writeExpectError(w http.ResponseWriter, r *http.Request, what string, err error) bool {
	var out error
	switch {
	case err == nil:
		return false
	case errors.Is(err, asset.ErrNotFound):
		out = errs.NotFound("asset not found")
	case errors.Is(err, ErrExpectationNotFound):
		out = errs.NotFound("no expected mark for that rule")
	case errors.Is(err, ErrNeedsPerson):
		out = errs.Forbidden("an expected mark can only be confirmed or cleared from a signed-in session, not an API key")
	case errors.Is(err, ErrProposalChanged):
		out = errs.Conflict("proposal changed; review the current mark before confirming")
	case errors.Is(err, ErrConfirmedMarkExists):
		out = errs.Conflict("a person already marked this rule expected; only a person can replace it")
	case errors.Is(err, ErrInvalidSource):
		out = errs.InvalidInput("source must be falco or tetragon")
	case errors.Is(err, ErrInvalidRule):
		out = errs.InvalidInput("rule must be 1 to 200 bytes of valid text")
	case errors.Is(err, ErrInvalidReason):
		out = errs.InvalidInput("reason must be 1 to 500 characters of valid text")
	case errors.Is(err, ErrExpiryMissing):
		out = errs.InvalidInput("expires_at is required: every expected mark must expire")
	case errors.Is(err, ErrExpiryInPast):
		out = errs.InvalidInput("expires_at must be in the future")
	case errors.Is(err, ErrExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 365 days away")
	case errors.Is(err, ErrAgentExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 30 days away on an API key")
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg(what + " failed")
		out = errs.Internal("failed to " + what)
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
