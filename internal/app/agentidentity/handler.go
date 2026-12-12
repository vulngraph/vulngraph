package agentidentity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// DefaultExchangePerIPPerMinute is the per-address budget for token
	// exchanges, shared by every workload behind one address (a CI runner pool,
	// a NAT gateway).
	DefaultExchangePerIPPerMinute = 60
	// maxBodyBytes bounds a request body; a workload JWT is a few KiB.
	maxBodyBytes = 32 << 10
	// exchangeRefusedDetail is every refused exchange's body: it says nothing
	// about which check failed.
	exchangeRefusedDetail = "token exchange refused"
)

// Handler serves the /api/agent-identities routes and POST /api/auth/agent-token.
type Handler struct {
	svc      *Service
	clientIP func(*http.Request) string
	limiter  *auth.KeyedLimiter
}

// NewHandler returns a Handler. clientIP resolves the caller's address
// (auth.Handler.ClientAddr) and keys limiter, the pre-authentication budget of
// the exchange route.
func NewHandler(svc *Service, clientIP func(*http.Request) string, limiter *auth.KeyedLimiter) *Handler {
	return &Handler{svc: svc, clientIP: clientIP, limiter: limiter}
}

type identityResponse struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Issuer        string    `json:"issuer"`
	Audience      string    `json:"audience"`
	Subject       string    `json:"subject"`
	Scope         string    `json:"scope"`
	MaxTTLSeconds int       `json:"max_ttl_seconds"`
	Enabled       bool      `json:"enabled"`
	OwnerUserID   string    `json:"owner_user_id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// AllowedTools and AllowedAccounts are absent when unlimited.
	AllowedTools    []string `json:"allowed_tools,omitempty"`
	AllowedAccounts []string `json:"allowed_accounts,omitempty"`
}

func toResponse(i Identity) identityResponse {
	return identityResponse{
		ID: i.ID, Name: i.Name, Issuer: i.Issuer, Audience: i.Audience, Subject: i.Subject,
		Scope: string(i.Scope), MaxTTLSeconds: i.MaxTTLSeconds, Enabled: i.Enabled,
		OwnerUserID: i.OwnerUserID, CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt,
		AllowedTools: i.Limits.Tools, AllowedAccounts: i.Limits.Accounts,
	}
}

// List returns every registered identity (admin).
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	ids, err := h.svc.List(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list agent identities failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list agent identities"))
		return
	}
	out := make([]identityResponse, len(ids))
	for i, id := range ids {
		out[i] = toResponse(id)
	}
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"items": out})
}

type createRequest struct {
	Name          string `json:"name"`
	Issuer        string `json:"issuer"`
	Audience      string `json:"audience"`
	Subject       string `json:"subject"`
	Scope         string `json:"scope"`
	MaxTTLSeconds int    `json:"max_ttl_seconds"`
	// AllowedTools and AllowedAccounts limit the identity's tokens; omitted
	// (null) leaves that axis unlimited.
	AllowedTools    []string `json:"allowed_tools"`
	AllowedAccounts []string `json:"allowed_accounts"`
}

// Create registers an identity owned by the calling admin (admin; the router
// also makes it session-only).
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	u, ok := auth.UserFromContext(r.Context())
	if !ok {
		errs.WriteHTTPError(w, errs.Forbidden("not authenticated"))
		return
	}
	var req createRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.Scope == "" {
		req.Scope = string(ScopeRead)
	}
	// Same clamp as API keys: the scope must not grant more than the creator's
	// own role. Invalid scopes map to viewer here and are rejected by Create.
	if auth.APIKeyScopeToRole(req.Scope).Privilege() > u.Role.Privilege() {
		errs.WriteHTTPError(w, errs.Forbidden("cannot register an identity with more privilege than your role"))
		return
	}
	id, err := h.svc.Create(r.Context(), NewIdentity{
		Name: req.Name, Issuer: req.Issuer, Audience: req.Audience, Subject: req.Subject,
		Scope: Scope(req.Scope), MaxTTLSeconds: req.MaxTTLSeconds, OwnerUserID: u.ID,
		Limits: auth.CredentialLimits{Tools: req.AllowedTools, Accounts: req.AllowedAccounts},
	})
	switch {
	case errors.Is(err, ErrFederationDisabled):
		errs.WriteHTTPError(w, errs.Conflict("agent federation is disabled; set AGENT_FEDERATION_ENABLED=true and restart to register identities"))
	case errors.Is(err, ErrDuplicate):
		errs.WriteHTTPError(w, errs.Conflict(ErrDuplicate.Error()))
	case isValidation(err):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("create agent identity failed")
		errs.WriteHTTPError(w, errs.Internal("failed to create agent identity"))
	default:
		writeJSON(r.Context(), w, http.StatusCreated, toResponse(id))
	}
}

func isValidation(err error) bool {
	for _, v := range []error{ErrNameRequired, ErrInvalidIssuer, ErrInvalidAudience, ErrInvalidSubject, ErrInvalidScope, ErrInvalidTTL, auth.ErrInvalidLimits} {
		if errors.Is(err, v) {
			return true
		}
	}
	return false
}

type patchRequest struct {
	Enabled *bool `json:"enabled"`
}

// SetEnabled turns an identity on or off (admin). It is the only edit:
// issuer, audience, subject and scope are fixed at creation.
func (h *Handler) SetEnabled(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req patchRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		errs.WriteHTTPError(w, errs.InvalidInput("enabled is required"))
		return
	}
	ident, err := h.svc.SetEnabled(r.Context(), id, *req.Enabled)
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("agent identity not found"))
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("update agent identity failed")
		errs.WriteHTTPError(w, errs.Internal("failed to update agent identity"))
	default:
		writeJSON(r.Context(), w, http.StatusOK, toResponse(ident))
	}
}

// Delete removes an identity and ends its outstanding tokens (admin).
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := h.svc.Delete(r.Context(), id)
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("agent identity not found"))
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("delete agent identity failed")
		errs.WriteHTTPError(w, errs.Internal("failed to delete agent identity"))
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

type exchangeRequest struct {
	SubjectToken        string `json:"subject_token"`
	RequestedTTLSeconds int    `json:"requested_ttl_seconds"`
}

type exchangeResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// Exchange trades a workload identity token for a short-lived access token.
// It is unauthenticated: the workload token is the credential. With agent
// federation off the route does not exist (404). Every refusal after the body
// parses is the same 401.
func (h *Handler) Exchange(w http.ResponseWriter, r *http.Request) {
	if !h.svc.Enabled() {
		errs.WriteHTTPError(w, errs.NotFound("not found"))
		return
	}
	ip := h.clientIP(r)
	if ok, wait := h.limiter.Allow(ip); !ok {
		errs.WriteHTTPRateLimitError(r.Context(), w, max(1, int(math.Ceil(wait.Seconds()))))
		return
	}
	var req exchangeRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.SubjectToken == "" || req.RequestedTTLSeconds < 0 {
		errs.WriteHTTPError(w, errs.InvalidInput("subject_token is required and requested_ttl_seconds must not be negative"))
		return
	}
	ctx := auth.ContextWithClientIP(r.Context(), ip)
	ex, err := h.svc.Exchange(ctx, ExchangeRequest(req))
	switch {
	case errors.Is(err, ErrExchangeRefused):
		errs.WriteHTTPErrorCtx(r.Context(), w, exchangeRefusedDetail, http.StatusUnauthorized)
	case errors.Is(err, ErrTooManyTokens):
		errs.WriteHTTPRateLimitError(r.Context(), w, 60)
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("agent token exchange failed")
		errs.WriteHTTPError(w, errs.Internal("token exchange failed"))
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		writeJSON(r.Context(), w, http.StatusOK, exchangeResponse{
			AccessToken: ex.AccessToken, TokenType: "Bearer", ExpiresIn: ex.ExpiresIn,
		})
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		errs.WriteHTTPError(w, errs.NotFound("agent identity not found"))
		return "", false
	}
	return id, true
}

// decodeStrict reads a JSON body capped at maxBodyBytes and rejects unknown
// fields and trailing values, so an attempt to edit issuer, audience or subject
// through PATCH is a 400.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be valid JSON with only the documented fields"))
		return false
	}
	// Exactly one value: a second one is how two requests would be smuggled
	// past a check that looked at the first.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be a single JSON object"))
		return false
	}
	return true
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
