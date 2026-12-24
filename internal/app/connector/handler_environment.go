package connector

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// setEnvironmentRequest is the whole declaration: what it does not name is
// cleared.
type setEnvironmentRequest struct {
	Environment string            `json:"environment"`
	Accounts    map[string]string `json:"account_environments"`
}

// SetEnvironment replaces the connector's environment declaration. Admin-only
// (gated by the router). Body: {"environment":"staging",
// "account_environments":{"123456789012":"prod"}}; "" and {} clear them.
func (h *Handler) SetEnvironment(w http.ResponseWriter, r *http.Request) {
	var body setEnvironmentRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid request body: "+err.Error()))
		return
	}
	d := EnvironmentDeclaration{Default: asset.Environment(body.Environment)}
	for acct, env := range body.Accounts {
		if d.Accounts == nil {
			d.Accounts = map[string]asset.Environment{}
		}
		d.Accounts[acct] = asset.Environment(env)
	}
	err := h.svc.SetEnvironment(r.Context(), r.PathValue("id"), d)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrInvalidEnvironment):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("SetEnvironment failed")
		errs.WriteHTTPError(w, errs.Internal("failed to set environment"))
	}
}

// accountEnvironmentsWire is the per-account declaration on the wire, never
// null.
func accountEnvironmentsWire(m map[string]asset.Environment) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = string(v)
	}
	return out
}
