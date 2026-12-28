package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// DriftRepo is the narrow interface the handler needs.
type DriftRepo interface {
	ReadDrift(ctx context.Context, q DriftQuery) (DriftRead, error)
	ReadPGDrift(ctx context.Context, pool pgDriftPool, q DriftQuery) (DriftRead, error)
}

// driftEventsResponse is GET /api/drift/events. Truncated says a query hit
// its limit, so the window may hold more events than returned.
type driftEventsResponse struct {
	Events    []DriftEvent `json:"events"`
	Truncated bool         `json:"truncated"`
}

// DriftHandler serves the drift feed (GET /api/drift/events), the Drift view
// (GET /api/drift/view) and the view's mute rules (/api/drift/mutes).
type DriftHandler struct {
	source *DriftSource
	view   *DriftViewService
	actor  func(context.Context) string
}

// NewDriftHandler constructs a DriftHandler over a drift source and the view
// service built on it.
func NewDriftHandler(source *DriftSource, view *DriftViewService) *DriftHandler {
	return &DriftHandler{source: source, view: view, actor: func(context.Context) string { return "" }}
}

// WithActor sets how the handler names the signed-in person a mute is
// recorded against (the session's email or id). The asset package cannot
// import auth, which depends on it, so the caller supplies it.
func (h *DriftHandler) WithActor(actor func(context.Context) string) *DriftHandler {
	h.actor = actor
	return h
}

// maxDriftSince bounds a drift lookback.
const maxDriftSince = 30 * 24 * time.Hour

// parseDriftSince reads the since parameter (default 24h, capped at 30 days).
func parseDriftSince(raw string) (time.Duration, error) {
	if raw == "" {
		return 24 * time.Hour, nil
	}
	since, err := time.ParseDuration(raw)
	if err != nil || since <= 0 {
		return 0, errors.New("invalid since parameter — use a Go duration e.g. 24h or 168h (there is no d unit)")
	}
	return min(since, maxDriftSince), nil
}

// Events handles GET /api/drift/events?since=24h&limit=100&kind=new_exposure
// Returns inventory changes (new assets, new exposures, changed assets) within
// the window. kind narrows the read itself, so a filter is never applied to a
// feed already capped by the other kinds.
func (h *DriftHandler) Events(w http.ResponseWriter, r *http.Request) {
	since, err := parseDriftSince(r.URL.Query().Get("since"))
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	limit := 200
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}

	kind, ok := ParseDriftKind(r.URL.Query().Get("kind"))
	if !ok {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid kind: use new_asset, new_exposure, removed_exposure or changed"))
		return
	}

	read, err := h.source.KindRead(r.Context(), since, limit, kind)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("drift events query failed")
		errs.WriteHTTPError(w, errs.Internal("drift query failed"))
		return
	}
	if read.ContextFailed {
		errs.WriteHTTPError(w, errs.Internal("drift context query failed"))
		return
	}
	events := read.Events
	if events == nil {
		events = []DriftEvent{}
	}
	writeDriftJSON(r.Context(), w, http.StatusOK, driftEventsResponse{Events: events, Truncated: read.Truncated})
}

// ParseDriftViewQuery reads a Drift view query from URL parameters, the
// shape GET /api/drift/view and the summarize_drift MCP tool share. List
// filters are comma-separated; "(none)" in one selects the changes with no
// value for it.
func ParseDriftViewQuery(v url.Values) (DriftViewQuery, error) {
	since, err := parseDriftSince(v.Get("since"))
	if err != nil {
		return DriftViewQuery{}, err
	}
	kind, ok := ParseDriftKind(v.Get("kind"))
	if !ok {
		return DriftViewQuery{}, errors.New("invalid kind: use new_asset, new_exposure, removed_exposure or changed")
	}
	q := DriftViewQuery{
		Since: since, Kind: kind,
		Providers: splitList(v.Get("provider")), Accounts: splitList(v.Get("account")),
		Regions: splitList(v.Get("region")), AssetTypes: splitList(v.Get("type")),
		HasFindings: v.Get("has_findings") == "true", Exposed: v.Get("exposed") == "true",
		Search: v.Get("q"), ShowHidden: v.Get("show_hidden") == "true",
		Group: v.Get("group"), Flat: v.Get("view") == "flat",
	}
	if g := q.Group; g != "" {
		if _, _, ok := parseDriftGroupKey(g); !ok {
			return DriftViewQuery{}, errors.New("invalid group: pass a key from a grouped view")
		}
	}
	for name, dst := range map[string]*int{"offset": &q.Offset, "limit": &q.Limit} {
		raw := v.Get(name)
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || (name == "limit" && (n == 0 || n > MaxDriftViewLimit)) {
			return DriftViewQuery{}, errors.New("invalid " + name + ": offset is 0 or more, limit 1 to 500")
		}
		*dst = n
	}
	return q, nil
}

// driftNoValue is the list filter value that selects the changes with no
// value for that facet (a GitHub change has no account), which the facets
// report as "". It cannot be an account, provider, region or asset type.
const driftNoValue = "(none)"

func splitList(raw string) []string {
	var out []string
	for _, v := range strings.Split(raw, ",") {
		switch v = strings.TrimSpace(v); v {
		case "":
		case driftNoValue:
			out = append(out, "")
		default:
			out = append(out, v)
		}
	}
	return out
}

// View handles GET /api/drift/view: the window's changes grouped (or flat,
// or one group's members) under the filters, with exact counts.
func (h *DriftHandler) View(w http.ResponseWriter, r *http.Request) {
	q, err := ParseDriftViewQuery(r.URL.Query())
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	v, err := h.view.View(r.Context(), q)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("drift view failed")
		errs.WriteHTTPError(w, errs.Internal("drift view failed"))
		return
	}
	writeDriftJSON(r.Context(), w, http.StatusOK, ToDriftViewResponse(v))
}

// ListMutes handles GET /api/drift/mutes.
func (h *DriftHandler) ListMutes(w http.ResponseWriter, r *http.Request) {
	ms, err := h.view.Mutes(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list drift mutes failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list drift mutes"))
		return
	}
	writeDriftJSON(r.Context(), w, http.StatusOK, ToDriftMuteList(ms))
}

// DriftMuteRequest is the body of POST /api/drift/mutes and the mute_drift
// MCP tool's arguments. expires_at defaults to DefaultDriftMuteLifetime from
// now; confirm_exposure must be true for a mute of new exposures.
type DriftMuteRequest struct {
	Kind            string     `json:"kind"`
	AssetType       string     `json:"asset_type"`
	Provider        string     `json:"provider"`
	AccountID       string     `json:"account_id"`
	Region          string     `json:"region"`
	Name            string     `json:"name"`
	NameMask        string     `json:"name_mask"`
	NameGlob        string     `json:"name_glob"`
	Reason          string     `json:"reason"`
	ExpiresAt       *time.Time `json:"expires_at"`
	ConfirmExposure bool       `json:"confirm_exposure"`
}

// Mute is the rule the request asks for; a zero ExpiresAt takes the default.
func (req DriftMuteRequest) Mute() DriftMute {
	m := DriftMute{
		Kind: DriftKind(req.Kind), AssetType: req.AssetType, Provider: req.Provider, AccountID: req.AccountID,
		Region: req.Region, Name: req.Name, NameMask: req.NameMask, NameGlob: req.NameGlob, Reason: req.Reason,
	}
	if req.ExpiresAt != nil {
		m.ExpiresAt = *req.ExpiresAt
	}
	return m
}

// PreviewMute handles GET /api/drift/mutes/preview: how many of the window's
// changes a rule with these fields would hide, so the Hide dialog says it
// before the rule is made. Read-only.
func (h *DriftHandler) PreviewMute(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	since, err := parseDriftSince(v.Get("since"))
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	m := DriftMute{
		Kind: DriftKind(v.Get("kind")), AssetType: v.Get("asset_type"), Provider: v.Get("provider"),
		AccountID: v.Get("account_id"), Region: v.Get("region"),
		Name: v.Get("name"), NameMask: v.Get("name_mask"), NameGlob: v.Get("name_glob"),
	}
	p, err := h.view.PreviewMute(r.Context(), since, m, nil)
	switch {
	case errors.Is(err, ErrDriftMuteInvalid):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("preview drift mute failed")
		errs.WriteHTTPError(w, errs.Internal("failed to preview drift mute"))
		return
	}
	writeDriftJSON(r.Context(), w, http.StatusOK, ToDriftMutePreviewResponse(p))
}

// CreateMute handles POST /api/drift/mutes. Admin-only (gated by the router);
// the author is taken from the session, never the body.
func (h *DriftHandler) CreateMute(w http.ResponseWriter, r *http.Request) {
	var req DriftMuteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with asset_type and optional kind, provider, account_id, region, one of name, name_mask and name_glob, reason, expires_at (RFC 3339) and confirm_exposure"))
		return
	}
	m, err := h.view.CreateMute(r.Context(), req.Mute(), h.actor(r.Context()), req.ConfirmExposure)
	switch {
	case errors.Is(err, ErrDriftMuteInvalid), errors.Is(err, ErrDriftMuteLimit), errors.Is(err, ErrDriftMuteUnconfirmed):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("create drift mute failed")
		errs.WriteHTTPError(w, errs.Internal("failed to create drift mute"))
		return
	}
	writeDriftJSON(r.Context(), w, http.StatusCreated, ToDriftMuteResponse(m))
}

// DeleteMute handles DELETE /api/drift/mutes/{id}. Admin-only (gated by the router).
func (h *DriftHandler) DeleteMute(w http.ResponseWriter, r *http.Request) {
	err := h.view.DeleteMute(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrDriftMuteNotFound):
		errs.WriteHTTPError(w, errs.NotFound("no drift mute with that id"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("delete drift mute failed")
		errs.WriteHTTPError(w, errs.Internal("failed to delete drift mute"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeDriftJSON(ctx context.Context, w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("drift: encode response failed")
	}
}
