package runtimeevent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Deliverer is the service surface the handler calls.
type Deliverer interface {
	Deliver(ctx context.Context, p Principal, cluster string, body io.Reader) (Counts, error)
}

// Reads is what the read routes call. *Reader implements it.
type Reads interface {
	ForAssetID(ctx context.Context, id string) (SummaryPage, error)
	Unmatched(ctx context.Context, cluster string) (SummaryPage, error)
}

// Handler serves POST /api/runtime-events/{cluster}, the two read routes and
// the expected-mark routes.
type Handler struct {
	svc    Deliverer
	reads  Reads
	expect Expecter
}

func NewHandler(svc Deliverer, reads Reads) *Handler { return &Handler{svc: svc, reads: reads} }

// readWindowDays is Retention as the responses state it.
const readWindowDays = int(Retention / (24 * time.Hour))

// AssetEventsResponse is one asset's per-rule summaries over the read window.
type AssetEventsResponse struct {
	AssetID               string      `json:"asset_id"`
	WindowDays            int         `json:"window_days"`
	Events                []AssetView `json:"events"`
	CoverageKnown         bool        `json:"coverage_known"`
	CoverageUnknownReason string      `json:"coverage_unknown_reason"`
	// HasMore is true when rules beyond Events exist: Events is then a lower bound.
	HasMore bool `json:"has_more"`
	// ExpectationsKnown is false when the expected marks could not be read: no
	// event then carries one, which does not mean nobody marked it.
	ExpectationsKnown bool `json:"expectations_known"`
	// MarkAssetID is the asset a new expected mark set from this page belongs
	// on: the asset itself, or for a pod the workload that owns it.
	MarkAssetID string `json:"mark_asset_id"`
	// Impact is the images the sampled containers run, their open findings,
	// and the asset's internet exposure. Absent when there are no events.
	Impact *ImpactView `json:"impact,omitempty"`
}

// UnmatchedResponse is a cluster's per-pod, per-rule summaries for events that
// found no asset over the read window.
type UnmatchedResponse struct {
	Cluster    string      `json:"cluster"`
	WindowDays int         `json:"window_days"`
	Events     []AssetView `json:"events"`
	HasMore    bool        `json:"has_more"`
}

// DeliverResponse reports what a delivery did.
type DeliverResponse struct {
	Accepted  int `json:"accepted"`
	Matched   int `json:"matched"`
	Unmatched int `json:"unmatched"`
	Ignored   int `json:"ignored"`
}

// PrincipalFromContext reads the API key RequireAuth attached. A session user
// yields a zero Principal, which MaySubmit refuses.
func PrincipalFromContext(ctx context.Context) Principal {
	var userID string
	if u, ok := auth.UserFromContext(ctx); ok {
		userID = u.ID
	}
	k, ok := auth.APIKeyFromContext(ctx)
	if !ok {
		return Principal{UserID: userID}
	}
	return Principal{KeyID: k.ID, Scope: k.Scope, OwnerRole: string(k.OwnerRole), UserID: userID}
}

// Post takes a delivery of sensor events for the cluster named in the path.
func (h *Handler) Post(w http.ResponseWriter, r *http.Request) {
	counts, err := h.svc.Deliver(r.Context(), PrincipalFromContext(r.Context()), r.PathValue("cluster"), r.Body)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(r.Context(), w, http.StatusAccepted, DeliverResponse(counts))
}

// GetAsset serves GET /api/assets/{id}/runtime-events.
func (h *Handler) GetAsset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	page, err := h.reads.ForAssetID(r.Context(), id)
	if err != nil {
		writeReadError(w, r, err)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, AssetEventsResponse{AssetID: id, WindowDays: readWindowDays, Events: AssetViews(page.Rules), CoverageKnown: false, CoverageUnknownReason: "sensor_coverage_unmeasured", HasMore: page.More, ExpectationsKnown: page.ExpectationsKnown, MarkAssetID: page.MarkAssetID, Impact: page.Impact.View()})
}

// GetUnmatched serves GET /api/runtime-events/unmatched?cluster=...
func (h *Handler) GetUnmatched(w http.ResponseWriter, r *http.Request) {
	cluster := r.URL.Query().Get("cluster")
	if !validClusterName(cluster) {
		errs.WriteHTTPError(w, errs.InvalidInput("cluster is required: 1 to 253 bytes of printable text"))
		return
	}
	page, err := h.reads.Unmatched(r.Context(), cluster)
	if err != nil {
		writeReadError(w, r, err)
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, UnmatchedResponse{Cluster: cluster, WindowDays: readWindowDays, Events: AssetViews(page.Rules), HasMore: page.More})
}

func writeReadError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, asset.ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
		return
	}
	log.FromContext(r.Context()).Error().Err(err).Msg("runtime events read failed")
	errs.WriteHTTPError(w, errs.Internal("failed to read runtime events"))
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}

// writeError maps a domain error onto its RFC 9457 response. An unknown
// cluster reads the same however it fails to match.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var limited *RateLimitError
	switch {
	case errors.Is(err, ErrTooLarge):
		errs.WriteHTTPErrorCtx(r.Context(), w, "request body exceeds the runtime-events limit", http.StatusRequestEntityTooLarge)
	case errors.Is(err, ErrForbidden):
		errs.WriteHTTPError(w, errs.Forbidden("a runtime_events-scoped API key is required"))
	case errors.Is(err, ErrInvalid):
		errs.WriteHTTPError(w, errs.InvalidInput(strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")))
	case errors.Is(err, ErrClusterNotFound):
		errs.WriteHTTPError(w, errs.NotFound("no live cluster with that name"))
	case errors.As(err, &limited):
		errs.WriteHTTPRateLimitError(r.Context(), w, limited.RetryAfterSeconds())
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("runtime events delivery failed")
		errs.WriteHTTPError(w, errs.Internal("failed to record runtime events"))
	}
}
