package asset

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// DriftRepo is the narrow interface the handler needs.
type DriftRepo interface {
	ReadDrift(ctx context.Context, since time.Duration, limit int, kind DriftKind, withFindings bool) (DriftRead, error)
	ReadPGDrift(ctx context.Context, pool pgDriftPool, since time.Duration, limit int, kind DriftKind, withFindings bool) (DriftRead, error)
}

// driftEventsResponse is GET /api/drift/events. Truncated says a query hit
// its limit, so the window may hold more events than returned.
type driftEventsResponse struct {
	Events    []DriftEvent `json:"events"`
	Truncated bool         `json:"truncated"`
}

// DriftHandler serves GET /api/drift/events.
// When a pgDriftPool is provided it uses the richer Postgres-backed query that
// surfaces changed assets (IP/name drift) in addition to new assets. Without a
// pool it falls back to the ClickHouse-only query.
type DriftHandler struct {
	source *DriftSource
}

// NewDriftHandlerWithPool constructs a DriftHandler that queries Postgres for
// new/changed assets and enriches them from ClickHouse.
func NewDriftHandlerWithPool(repo *CHRepo, pool pgDriftPool) *DriftHandler {
	return &DriftHandler{source: NewDriftSource(repo, pool)}
}

// Events handles GET /api/drift/events?since=24h&limit=100&kind=new_exposure
// Returns inventory changes (new assets, new exposures, changed assets) within
// the window. kind narrows the read itself, so a filter is never applied to a
// feed already capped by the other kinds.
func (h *DriftHandler) Events(w http.ResponseWriter, r *http.Request) {
	sinceStr := r.URL.Query().Get("since")
	if sinceStr == "" {
		sinceStr = "24h"
	}
	since, err := time.ParseDuration(sinceStr)
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid since parameter — use a Go duration e.g. 24h or 168h (there is no d unit)"))
		return
	}
	if since > 30*24*time.Hour {
		since = 30 * 24 * time.Hour // cap at 30 days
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
	events := read.Events
	if events == nil {
		events = []DriftEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(driftEventsResponse{Events: events, Truncated: read.Truncated})
}
