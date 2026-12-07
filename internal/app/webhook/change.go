package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/webhooksig"
)

// ChangeScheduler returns true when a future inventory read covers this hint.
// A running job might have already read the changed resource.
type ChangeScheduler interface {
	ScheduleChange(context.Context, string) (bool, error)
}

type ChangeHandler struct {
	connectors ConnectorLookup
	jobs       ChangeScheduler
}

func NewChangeHandler(c ConnectorLookup, j ChangeScheduler) *ChangeHandler {
	return &ChangeHandler{connectors: c, jobs: j}
}

// ServeHTTP accepts a signed refresh hint from a connector-specific relay.
// The collector obtains all inventory data from its configured provider.
func (h *ChangeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	unauthorized := func() {
		errs.WriteHTTPErrorCtx(r.Context(), w, "signature verification failed", http.StatusUnauthorized)
	}
	if _, err := uuid.Parse(id); err != nil {
		unauthorized()
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid connector change body"))
		return
	}
	c, err := h.connectors.Get(r.Context(), id)
	if errors.Is(err, connector.ErrNotFound) {
		unauthorized()
		return
	}
	if err != nil {
		errs.WriteHTTPError(w, errs.Internal("connector lookup failed"))
		return
	}
	if !c.Enabled || !c.Type.Valid() || c.Type == connector.TypeAWSOrg || c.Type == connector.TypeDemo || webhooksig.Verify(r.Header, c.Config["change_event_secret"], body, time.Now(), webhooksig.DefaultWindow) != nil {
		unauthorized()
		return
	}
	var hint struct {
		ConnectorID string `json:"connector_id"`
		DeliveryID  string `json:"delivery_id"`
	}
	if json.Unmarshal(body, &hint) != nil || hint.ConnectorID != c.ID || hint.ConnectorID != id || len(hint.DeliveryID) == 0 || len(hint.DeliveryID) > 256 {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid connector or delivery ID"))
		return
	}
	covered, err := h.jobs.ScheduleChange(r.Context(), id)
	if err != nil || !covered {
		w.Header().Set("Retry-After", "15")
		errs.WriteHTTPErrorCtx(r.Context(), w, "retry connector change delivery", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
