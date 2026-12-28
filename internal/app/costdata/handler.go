package costdata

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Svc is the service interface the Handler depends on.
type Svc interface {
	GetSnapshots(ctx context.Context, connectorID string, days int) ([]CostSnapshot, error)
	GetAnomalies(ctx context.Context, connectorID string) ([]CostAnomaly, error)
	Report(ctx context.Context) (StatusReport, error)
	SpendReader
	OpportunityReader
}

// Handler serves cost data endpoints.
type Handler struct {
	svc Svc
}

func NewHandler(svc Svc) *Handler { return &Handler{svc: svc} }

// SnapshotResponse is the wire shape of a single cost snapshot.
type SnapshotResponse struct {
	ConnectorID string  `json:"connector_id"`
	AccountID   string  `json:"account_id"`
	Service     string  `json:"service"`
	CostUSD     float64 `json:"cost_usd"`
	PeriodDate  string  `json:"period_date"`
}

// AnomalyResponse is the wire shape of a detected cost anomaly.
type AnomalyResponse struct {
	ConnectorID   string  `json:"connector_id"`
	Service       string  `json:"service"`
	LatestCostUSD float64 `json:"latest_cost_usd"`
	RollingAvgUSD float64 `json:"rolling_avg_usd"`
	DeltaUSD      float64 `json:"delta_usd"`
	PeriodDate    string  `json:"period_date"`
}

// AnomaliesResponse includes the collection coverage of the requested connector.
type AnomaliesResponse struct {
	Items               []AnomalyResponse `json:"items"`
	CollectionKnown     bool              `json:"collection_known"`
	UncoveredConnectors []string          `json:"uncovered_connectors"`
}

// NewAnomaliesPage marks unknown collection even when old snapshots exist.
func NewAnomaliesPage(anomalies []CostAnomaly, report StatusReport, connectorID string) AnomaliesResponse {
	out := AnomaliesResponse{Items: NewAnomaliesResponse(anomalies), UncoveredConnectors: []string{}}
	if report.Run.Known && report.Run.Enabled {
		for _, s := range report.Connectors {
			if s.ConnectorID == connectorID && s.Outcome == OutcomeOK && s.SnapshotsStored > 0 &&
				!s.LastCollectedAt.IsZero() && time.Since(s.LastCollectedAt) <= usageStaleAfter &&
				!s.LatestPeriod.IsZero() && time.Since(s.LatestPeriod) <= usageStaleAfter {
				out.CollectionKnown = true
				break
			}
		}
	}
	if !out.CollectionKnown {
		out.UncoveredConnectors = append(out.UncoveredConnectors, connectorID)
	}
	return out
}

// Snapshots handles GET /api/cost/snapshots?connector_id=X[&days=N].
func (h *Handler) Snapshots(w http.ResponseWriter, r *http.Request) {
	connectorID := r.URL.Query().Get("connector_id")
	if connectorID == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("connector_id is required"))
		return
	}

	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 365 {
			errs.WriteHTTPError(w, errs.InvalidInput("days must be between 1 and 365"))
			return
		}
		days = n
	}

	snaps, err := h.svc.GetSnapshots(r.Context(), connectorID, days)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("connector_id", connectorID).Msg("list cost snapshots failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list cost snapshots"))
		return
	}

	writeJSON(r.Context(), w, http.StatusOK, map[string]any{"items": NewSnapshotsResponse(snaps)})
}

// NewSnapshotsResponse is the items of GET /api/cost/snapshots.
func NewSnapshotsResponse(snaps []CostSnapshot) []SnapshotResponse {
	out := make([]SnapshotResponse, len(snaps))
	for i, s := range snaps {
		out[i] = SnapshotResponse{
			ConnectorID: s.ConnectorID,
			AccountID:   s.AccountID,
			Service:     s.Service,
			CostUSD:     s.CostUSD,
			PeriodDate:  s.PeriodDate.Format(time.DateOnly),
		}
	}
	return out
}

// Anomalies handles GET /api/cost/anomalies?connector_id=X.
func (h *Handler) Anomalies(w http.ResponseWriter, r *http.Request) {
	connectorID := r.URL.Query().Get("connector_id")
	if connectorID == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("connector_id is required"))
		return
	}

	anomalies, err := h.svc.GetAnomalies(r.Context(), connectorID)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("connector_id", connectorID).Msg("detect cost anomalies failed")
		errs.WriteHTTPError(w, errs.Internal("failed to detect cost anomalies"))
		return
	}

	report, err := h.svc.Report(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("cost collection status failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read cost collection status"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewAnomaliesPage(anomalies, report, connectorID))
}

// NewAnomaliesResponse is the items of GET /api/cost/anomalies.
func NewAnomaliesResponse(anomalies []CostAnomaly) []AnomalyResponse {
	out := make([]AnomalyResponse, len(anomalies))
	for i, a := range anomalies {
		out[i] = AnomalyResponse{
			ConnectorID:   a.ConnectorID,
			Service:       a.Service,
			LatestCostUSD: a.LatestCostUSD,
			RollingAvgUSD: a.RollingAvgUSD,
			DeltaUSD:      a.DeltaUSD,
			PeriodDate:    a.PeriodDate.Format(time.DateOnly),
		}
	}
	return out
}

// collectStatusResponse is the wire shape of one connector's collection state.
type collectStatusResponse struct {
	ConnectorID     string `json:"connector_id"`
	AccountID       string `json:"account_id,omitempty"`
	AccountKnown    bool   `json:"account_known"`
	Outcome         string `json:"outcome"`
	Detail          string `json:"detail,omitempty"`
	AttemptAt       string `json:"attempt_at,omitempty"`
	SnapshotsStored int    `json:"snapshots_stored"`
	LastCollectedAt string `json:"last_collected_at,omitempty"`
}

// StatusResponse tells a client WHY the cost panels are empty. Without it,
// "no anomalies" was the rendering of a permission denial, a config skip, and a
// genuine zero alike.
type StatusResponse struct {
	Connectors            []collectStatusResponse `json:"connectors"`
	SnapshotsTotal        int                     `json:"snapshots_total"`
	Collected             bool                    `json:"collected"`
	RequiredIAMPermission string                  `json:"required_iam_permission"`
	// CollectionState is the worker's switch at its last run: enabled,
	// disabled (COST_COLLECT_DISABLED or OFFLINE_MODE), or unknown when no run
	// has been recorded.
	CollectionState string `json:"collection_state"`
	LastRunAt       string `json:"last_run_at,omitempty"`
}

// Collection states.
const (
	CollectionEnabled  = "enabled"
	CollectionDisabled = "disabled"
	CollectionUnknown  = "unknown"
)

// Status handles GET /api/cost/status: per-connector collection outcomes plus the
// IAM permission collection needs, so an operator sees the cause instead of an
// empty list.
func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	report, err := h.svc.Report(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("cost collection status failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read cost collection status"))
		return
	}

	writeJSON(r.Context(), w, http.StatusOK, NewStatusResponse(report))
}

// NewStatusResponse shapes the collection report as GET /api/cost/status returns it.
func NewStatusResponse(report StatusReport) StatusResponse {
	statuses := report.Connectors
	resp := StatusResponse{
		Connectors:            make([]collectStatusResponse, len(statuses)),
		RequiredIAMPermission: RequiredIAMPermission,
		CollectionState:       CollectionUnknown,
	}
	if report.Run.Known {
		resp.CollectionState = CollectionDisabled
		if report.Run.Enabled {
			resp.CollectionState = CollectionEnabled
		}
		resp.LastRunAt = report.Run.RanAt.UTC().Format(time.RFC3339)
	}
	for i, s := range statuses {
		resp.SnapshotsTotal += s.SnapshotsStored
		row := collectStatusResponse{
			ConnectorID:     s.ConnectorID,
			Outcome:         s.Outcome,
			Detail:          OutcomeDetail(s.Outcome),
			SnapshotsStored: s.SnapshotsStored,
		}
		if s.AccountKnown() {
			row.AccountID, row.AccountKnown = s.AccountID, true
		}
		if !s.AttemptAt.IsZero() {
			row.AttemptAt = s.AttemptAt.UTC().Format(time.RFC3339)
		}
		if !s.LastCollectedAt.IsZero() {
			row.LastCollectedAt = s.LastCollectedAt.UTC().Format(time.RFC3339)
		}
		resp.Connectors[i] = row
	}
	resp.Collected = resp.SnapshotsTotal > 0
	return resp
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
