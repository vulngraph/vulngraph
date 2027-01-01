package connector

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type setEKSDiscoveryRequest struct {
	Enabled    *bool  `json:"enabled"`
	AllowCIDRs string `json:"eks_endpoint_allow_cidrs"`
}

// SetEKSDiscovery toggles EKS discovery and its private-endpoint CIDR
// allowlist on an existing AWS connector. Admin-only and session-only (gated by
// the router). Body: {"enabled":true,"eks_endpoint_allow_cidrs":"10.0.0.0/8"}.
func (h *Handler) SetEKSDiscovery(w http.ResponseWriter, r *http.Request) {
	var body setEKSDiscoveryRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid request body: "+err.Error()))
		return
	}
	if body.Enabled == nil {
		errs.WriteHTTPError(w, errs.InvalidInput("enabled is required"))
		return
	}
	var by string
	if h.actor != nil {
		by = h.actor(r.Context())
	}
	err := h.svc.SetEKSDiscovery(r.Context(), r.PathValue("id"), *body.Enabled, body.AllowCIDRs, by)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrInvalidConfig):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("SetEKSDiscovery failed")
		errs.WriteHTTPError(w, errs.Internal("failed to set EKS discovery"))
	}
}
