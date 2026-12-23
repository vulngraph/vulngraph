package mcpauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxBodyBytes bounds a registration, token or consent body.
const maxBodyBytes = 32 << 10

// Handler serves the OAuth endpoints (/.well-known/*, /oauth/*) and the
// signed-in consent and grant routes (/api/oauth/*).
type Handler struct {
	svc             *Service
	clientIP        func(*http.Request) string
	limiter         *auth.KeyedLimiter
	registerLimiter *auth.KeyedLimiter
}

// RegistrationsPerAddressPerDay bounds how much of the registry one address
// can fill.
const RegistrationsPerAddressPerDay = 50

// NewHandler returns a Handler; limiter is the per-address budget of the
// unauthenticated register, authorize and token routes.
func NewHandler(svc *Service, clientIP func(*http.Request) string, limiter *auth.KeyedLimiter) *Handler {
	return &Handler{svc: svc, clientIP: clientIP, limiter: limiter}
}

// registrationKey keys the daily registration budget by client address, an
// IPv6 one by its /64: one host or subscriber usually holds the whole prefix.
func registrationKey(clientIP func(*http.Request) string) func(*http.Request) string {
	return func(r *http.Request) string {
		ip := clientIP(r)
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is6() || a.Is4In6() {
			return ip
		}
		p, err := a.WithZone("").Prefix(64)
		if err != nil {
			return ip
		}
		return p.String()
	}
}

// WithRegistrationLimiter adds a second, per-address budget that only
// registration spends (RegistrationsPerAddressPerDay).
func (h *Handler) WithRegistrationLimiter(l *auth.KeyedLimiter) *Handler {
	h.registerLimiter = l
	return h
}

// ── Status ──────────────────────────────────────────────────────────────────

// StatusResponse says whether the MCP OAuth authorization server is mounted.
type StatusResponse struct {
	Enabled bool `json:"enabled"`
}

// Status answers GET /api/oauth/status. It is registered whether or not the
// authorization server is (MCP_OAUTH_ISSUER set), so the MCP page can tell
// "OAuth is off" apart from a read that failed.
func Status(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(r.Context(), w, http.StatusOK, StatusResponse{Enabled: enabled})
	}
}

// ── Metadata ────────────────────────────────────────────────────────────────

// ProtectedResource serves RFC 9728 metadata for the MCP endpoint.
func (h *Handler) ProtectedResource(w http.ResponseWriter, r *http.Request) {
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"resource":                 h.svc.Resource(),
		"authorization_servers":    []string{h.svc.Issuer()},
		"scopes_supported":         SupportedScopes,
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Vulngraph MCP",
	})
}

// AuthorizationServer serves RFC 8414 metadata.
func (h *Handler) AuthorizationServer(w http.ResponseWriter, r *http.Request) {
	iss := h.svc.Issuer()
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         iss + "/oauth/authorize",
		"token_endpoint":                                 iss + "/oauth/token",
		"registration_endpoint":                          iss + "/oauth/register",
		"scopes_supported":                               SupportedScopes,
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          false,
	})
}

// ── Registration ────────────────────────────────────────────────────────────

type registerRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

type registerResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// Register handles POST /oauth/register (RFC 7591). Unknown metadata fields
// are ignored, as the RFC requires.
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limiter, h.clientIP) || !h.allow(w, r, h.registerLimiter, registrationKey(h.clientIP)) {
		return
	}
	var req registerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeOAuthError(r.Context(), w, http.StatusBadRequest, oauthErr(ErrCodeInvalidClientMeta, "the body must be a JSON object"))
		return
	}
	c, err := h.svc.Register(r.Context(), req.ClientName, req.RedirectURIs, req.TokenEndpointAuthMethod, req.GrantTypes, req.ResponseTypes)
	var oe *OAuthError
	switch {
	case errors.As(err, &oe):
		writeOAuthError(r.Context(), w, http.StatusBadRequest, oe)
	case errors.Is(err, ErrTooManyClients):
		writeOAuthError(r.Context(), w, http.StatusServiceUnavailable, oauthErr(ErrCodeTemporarilyUnavail, "the client registry is full; an admin must remove unused clients"))
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("mcpauth: register failed")
		writeOAuthError(r.Context(), w, http.StatusInternalServerError, oauthErr(ErrCodeTemporarilyUnavail, "registration failed"))
	default:
		writeJSON(r.Context(), w, http.StatusCreated, registerResponse{
			ClientID: c.ID, ClientIDIssuedAt: c.CreatedAt.Unix(), ClientName: c.Name, RedirectURIs: c.RedirectURIs,
			GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
		})
	}
}

// ── Authorization ───────────────────────────────────────────────────────────

// Authorize handles GET /oauth/authorize: it holds a valid request and sends
// the browser to the consent page. A refusal goes to the client's redirect
// URI when that checked out, and to the consent page's error view otherwise.
func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limiter, h.clientIP) {
		return
	}
	q := r.URL.Query()
	req, redirect, err := h.svc.Authorize(r.Context(), AuthorizeParams{
		ResponseType: q.Get("response_type"), ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"),
		State: q.Get("state"), CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"),
		Scope: q.Get("scope"), Resource: q.Get("resource"),
	})
	var oe *OAuthError
	switch {
	case err == nil:
		http.Redirect(w, r, h.svc.Issuer()+"/oauth/consent?request="+url.QueryEscape(req.ID), http.StatusFound)
	case errors.As(err, &oe) && redirect != "":
		http.Redirect(w, r, ErrorRedirect(redirect, q.Get("state"), h.svc.Issuer(), oe.Code, oe.Description), http.StatusFound)
	case errors.As(err, &oe):
		http.Redirect(w, r, h.svc.Issuer()+"/oauth/consent?"+url.Values{"error": {oe.Code}, "error_description": {oe.Description}}.Encode(), http.StatusFound)
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("mcpauth: authorize failed")
		errs.WriteHTTPError(w, errs.Internal("authorization failed"))
	}
}

// ── Token ───────────────────────────────────────────────────────────────────

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Token handles POST /oauth/token (form-encoded, RFC 6749 section 3.2).
func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, h.limiter, h.clientIP) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(r.Context(), w, http.StatusBadRequest, oauthErr(ErrCodeInvalidRequest, "the body must be form-encoded"))
		return
	}
	f := r.PostForm
	var t Tokens
	var err error
	switch f.Get("grant_type") {
	case "authorization_code":
		t, err = h.svc.ExchangeCode(r.Context(), f.Get("client_id"), f.Get("code"), f.Get("redirect_uri"), f.Get("code_verifier"), f.Get("resource"))
	case "refresh_token":
		t, err = h.svc.Refresh(r.Context(), f.Get("client_id"), f.Get("refresh_token"), f.Get("resource"))
	default:
		err = oauthErr(ErrCodeUnsupportedGrantType, "grant_type must be authorization_code or refresh_token")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	var oe *OAuthError
	switch {
	case errors.As(err, &oe):
		writeOAuthError(r.Context(), w, http.StatusBadRequest, oe)
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("mcpauth: token request failed")
		writeOAuthError(r.Context(), w, http.StatusInternalServerError, oauthErr(ErrCodeTemporarilyUnavail, "the token could not be issued"))
	default:
		writeJSON(r.Context(), w, http.StatusOK, tokenResponse{
			AccessToken: t.AccessToken, TokenType: "Bearer", ExpiresIn: t.ExpiresIn, RefreshToken: t.RefreshToken, Scope: t.Scope,
		})
	}
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request, l *auth.KeyedLimiter, key func(*http.Request) string) bool {
	if l == nil {
		return true
	}
	if ok, wait := l.Allow(key(r)); !ok {
		errs.WriteHTTPRateLimitError(r.Context(), w, max(1, int(math.Ceil(wait.Seconds()))))
		return false
	}
	return true
}

// ── Consent and grants (signed in) ──────────────────────────────────────────

type consentResponse struct {
	ID           string `json:"id"`
	ClientID     string `json:"client_id"`
	ClientName   string `json:"client_name"`
	RedirectURI  string `json:"redirect_uri"`
	RedirectHost string `json:"redirect_host"`
	// Loopback is true only for http on a loopback host: a native app's
	// scheme with host localhost is whatever app claims that scheme.
	Loopback      bool      `json:"loopback"`
	RequestedRole string    `json:"requested_role"`
	MaxRole       string    `json:"max_role"`
	Resource      string    `json:"resource"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// GetRequest handles GET /api/oauth/requests/{id}.
func (h *Handler) GetRequest(w http.ResponseWriter, r *http.Request) {
	a, err := h.svc.GetRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	ru, _ := url.Parse(a.RedirectURI)
	writeJSON(r.Context(), w, http.StatusOK, consentResponse{
		ID: a.ID, ClientID: a.ClientID, ClientName: a.ClientName, RedirectURI: a.RedirectURI,
		RedirectHost: ru.Hostname(), Loopback: ru.Scheme == "http" && isLoopback(ru.Hostname()),
		RequestedRole: string(a.Role), MaxRole: string(MaxRole(u.Role)), Resource: a.Resource, ExpiresAt: a.ExpiresAt,
	})
}

type approveRequest struct {
	Role            string   `json:"role"`
	AllowedTools    []string `json:"allowed_tools"`
	AllowedAccounts []string `json:"allowed_accounts"`
}

type redirectResponse struct {
	RedirectTo string `json:"redirect_to"`
}

// Approve handles POST /api/oauth/requests/{id}/approve.
func (h *Handler) Approve(w http.ResponseWriter, r *http.Request) {
	var req approveRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be valid JSON with only the documented fields"))
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be a single JSON object"))
		return
	}
	to, err := h.svc.Approve(r.Context(), r.PathValue("id"), Approval{
		Role: Role(req.Role), Limits: auth.CredentialLimits{Tools: req.AllowedTools, Accounts: req.AllowedAccounts},
	})
	if err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, redirectResponse{RedirectTo: to})
}

// Deny handles POST /api/oauth/requests/{id}/deny.
func (h *Handler) Deny(w http.ResponseWriter, r *http.Request) {
	to, err := h.svc.Deny(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, redirectResponse{RedirectTo: to})
}

type grantResponse struct {
	ID              string     `json:"id"`
	ClientID        string     `json:"client_id"`
	ClientName      string     `json:"client_name"`
	RedirectURIs    []string   `json:"redirect_uris"`
	UserID          string     `json:"user_id"`
	Role            string     `json:"role"`
	AllowedTools    []string   `json:"allowed_tools,omitempty"`
	AllowedAccounts []string   `json:"allowed_accounts,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at"`
}

// ListGrants handles GET /api/oauth/grants (?all=true for an admin).
func (h *Handler) ListGrants(w http.ResponseWriter, r *http.Request) {
	gs, err := h.svc.ListGrants(r.Context(), r.URL.Query().Get("all") == "true")
	if err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	out := make([]grantResponse, len(gs))
	for i, g := range gs {
		out[i] = grantResponse{
			ID: g.ID, ClientID: g.ClientID, ClientName: g.ClientName, RedirectURIs: g.RedirectURIs, UserID: g.UserID,
			Role: string(g.Role), AllowedTools: g.Limits.Tools, AllowedAccounts: g.Limits.Accounts,
			CreatedAt: g.CreatedAt, LastUsedAt: g.LastUsedAt,
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"items": out})
}

// RevokeGrant handles DELETE /api/oauth/grants/{id}.
func (h *Handler) RevokeGrant(w http.ResponseWriter, r *http.Request) {
	if _, err := h.svc.Revoke(r.Context(), r.PathValue("id")); err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type clientResponse struct {
	ID              string    `json:"id"`
	ClientName      string    `json:"client_name"`
	RedirectURIs    []string  `json:"redirect_uris"`
	CreatedAt       time.Time `json:"created_at"`
	LiveGrants      int       `json:"live_grants"`
	PendingRequests int       `json:"pending_requests"`
}

// ListClients handles GET /api/oauth/clients (admin).
func (h *Handler) ListClients(w http.ResponseWriter, r *http.Request) {
	cs, err := h.svc.ListClients(r.Context())
	if err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	out := make([]clientResponse, len(cs))
	for i, c := range cs {
		out[i] = clientResponse{
			ID: c.ID, ClientName: c.Name, RedirectURIs: c.RedirectURIs, CreatedAt: c.CreatedAt,
			LiveGrants: c.LiveGrants, PendingRequests: c.PendingRequests,
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"items": out})
}

// DeleteClient handles DELETE /api/oauth/clients/{id} (admin).
func (h *Handler) DeleteClient(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		writeAPIError(r.Context(), w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeAPIError(ctx context.Context, w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("no such pending request, grant or client (a consent expires after 10 minutes)"))
	case errors.Is(err, ErrForbidden):
		errs.WriteHTTPError(w, errs.Forbidden(err.Error()))
	case errors.Is(err, auth.ErrInvalidLimits):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
	default:
		log.FromContext(ctx).Error().Err(err).Msg("mcpauth: request failed")
		errs.WriteHTTPError(w, errs.Internal("the request failed"))
	}
}

// writeOAuthError writes an RFC 6749 section 5.2 error body: the OAuth
// endpoints answer in the protocol's own format, not RFC 9457, because MCP
// clients parse it.
func writeOAuthError(ctx context.Context, w http.ResponseWriter, status int, err error) {
	var oe *OAuthError
	if !errors.As(err, &oe) {
		oe = &OAuthError{Code: ErrCodeTemporarilyUnavail}
	}
	writeJSON(ctx, w, status, map[string]string{"error": oe.Code, "error_description": oe.Description})
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}

// CORS lets a browser-based MCP client read the metadata and call the
// registration and token endpoints. None of them reads a cookie, so any
// origin may call them; next nil answers a preflight.
func CORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if next == nil || r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}
