package ownerconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxRequestBytes bounds a save: MaxOwnerAliasGroups groups of
// MaxAliasesPerGroup labels fit with room to spare.
const maxRequestBytes = 512 * 1024

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type aliasGroupJSON struct {
	Canonical string   `json:"canonical"`
	Aliases   []string `json:"aliases"`
}

// OwnerSettingsResponse is GET/PUT /api/settings/ownership.
type OwnerSettingsResponse struct {
	// TagKeys are the saved owner tag keys, consulted after EnvTagKeys.
	TagKeys []string `json:"tag_keys"`
	// EnvTagKeys are OWNER_TAG_KEYS and the built-in defaults, read-only here.
	EnvTagKeys []string         `json:"env_tag_keys"`
	Aliases    []aliasGroupJSON `json:"aliases"`
	UpdatedBy  string           `json:"updated_by,omitempty"`
	UpdatedAt  *time.Time       `json:"updated_at,omitempty"`
}

type putRequest struct {
	TagKeys []string         `json:"tag_keys"`
	Aliases []aliasGroupJSON `json:"aliases"`
}

// OwnerKeySuggestionsResponse is GET /api/settings/ownership/suggestions.
type OwnerKeySuggestionsResponse struct {
	Items     []suggestionJSON `json:"items"`
	Truncated bool             `json:"truncated"`
}

type suggestionJSON struct {
	Key    string `json:"key"`
	Assets int    `json:"assets"`
}

// Get serves the owner configuration.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	st, err := h.svc.Get(r.Context())
	if err != nil {
		internalError(w, r, err, "failed to read the owner configuration")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.response(st))
}

// Put replaces the owner configuration. Admin-gated in the router.
func (h *Handler) Put(w http.ResponseWriter, r *http.Request) {
	var req putRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with tag_keys (a list of tag keys) and aliases (a list of {canonical, aliases})"))
		return
	}
	st := Settings{TagKeys: req.TagKeys}
	for _, g := range req.Aliases {
		st.Aliases = append(st.Aliases, asset.OwnerAliasGroup{Canonical: g.Canonical, Aliases: g.Aliases})
	}
	saved, err := h.svc.Put(r.Context(), st)
	switch {
	case errors.Is(err, asset.ErrInvalidOwnerConfig):
		errs.WriteHTTPError(w, errs.InvalidInput(invalidDetail(err)))
		return
	case errors.Is(err, ErrNeedsPerson):
		errs.WriteHTTPError(w, errs.Forbidden("the owner configuration can only be changed from a signed-in session, not an API key"))
		return
	case err != nil:
		internalError(w, r, err, "failed to save the owner configuration")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.response(saved))
}

// Suggestions serves the owner-like tag keys resolution does not consult.
func (h *Handler) Suggestions(w http.ResponseWriter, r *http.Request) {
	items, truncated, err := h.svc.Suggestions(r.Context())
	switch {
	case errors.Is(err, ErrUnavailable):
		errs.WriteHTTPError(w, errs.Unavailable("owner tag key suggestions are not available on this server"))
		return
	case err != nil:
		internalError(w, r, err, "failed to read the owner tag key suggestions")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSuggestionsResponse(items, truncated))
}

// NewSuggestionsResponse is GET /api/settings/ownership/suggestions.
func NewSuggestionsResponse(items []Suggestion, truncated bool) OwnerKeySuggestionsResponse {
	out := OwnerKeySuggestionsResponse{Items: make([]suggestionJSON, len(items)), Truncated: truncated}
	for i, s := range items {
		out.Items[i] = suggestionJSON(s)
	}
	return out
}

func (h *Handler) response(st Settings) OwnerSettingsResponse {
	return NewSettingsResponse(st, h.svc.EnvTagKeys())
}

// NewSettingsResponse is GET /api/settings/ownership for the saved settings
// and the owner tag keys set outside them.
func NewSettingsResponse(st Settings, envKeys []string) OwnerSettingsResponse {
	out := OwnerSettingsResponse{
		TagKeys: nonNil(st.TagKeys), EnvTagKeys: nonNil(envKeys),
		Aliases: make([]aliasGroupJSON, len(st.Aliases)), UpdatedBy: st.UpdatedBy,
	}
	for i, g := range st.Aliases {
		out.Aliases[i] = aliasGroupJSON{Canonical: g.Canonical, Aliases: nonNil(g.Aliases)}
	}
	if !st.UpdatedAt.IsZero() {
		at := st.UpdatedAt
		out.UpdatedAt = &at
	}
	return out
}

// invalidDetail is the validation's own sentence, without the wrapping.
func invalidDetail(err error) string {
	msg := err.Error()
	marker := asset.ErrInvalidOwnerConfig.Error() + ": "
	if i := strings.LastIndex(msg, marker); i >= 0 {
		return msg[i+len(marker):]
	}
	return "invalid owner configuration"
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func internalError(w http.ResponseWriter, r *http.Request, err error, msg string) {
	log.FromContext(r.Context()).Error().Err(err).Msg(msg)
	errs.WriteHTTPError(w, errs.Internal(msg))
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
