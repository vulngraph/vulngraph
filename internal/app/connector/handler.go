package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Syncer enqueues an immediate sync for a connector, or an immediate
// organization discovery for an aws_org connector. Implemented by the jobs
// package; injected so the connector handler stays free of River.
type Syncer interface {
	EnqueueSync(ctx context.Context, connectorID string) error
	EnqueueOrgDiscovery(ctx context.Context) error
}

type Handler struct {
	svc    *Service
	syncer Syncer
	actor  func(context.Context) string
}

func NewHandler(svc *Service, syncer Syncer) *Handler {
	return &Handler{svc: svc, syncer: syncer}
}

// WithActor attaches the caller-identity lookup used for audited connector
// changes (without importing auth from connector).
func (h *Handler) WithActor(fn func(context.Context) string) *Handler {
	h.actor = fn
	return h
}

// ConnectorResponse never includes Config — credentials never leave the server.
// ConnectorResponse is a connector's metadata on the wire: never its config or credentials.
type ConnectorResponse struct {
	ID            string     `json:"id"`
	Type          string     `json:"type"`
	Name          string     `json:"name"`
	Enabled       bool       `json:"enabled"`
	EventSource   string     `json:"event_source,omitempty"`
	SyncStatus    string     `json:"sync_status"`
	SyncError     string     `json:"sync_error,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	// Stale is true when an enabled connector has not SUCCEEDED within
	// DefaultStaleAfter — surfaces a collector that has silently stopped working
	// (distinct from sync_status=error, which flags one that is actively failing,
	// and measured against last success so a repeatedly-erroring connector is caught).
	Stale bool `json:"stale"`
	// PartiallyStale is true when an enabled connector has racked up
	// DefaultPartialStreakThreshold+ consecutive Partial syncs — a best-effort
	// collector (e.g. one AWS global service) has been skipping on every recent
	// run. Distinct from Stale: a Partial sync still succeeds overall
	// (sync_status stays "ok", last_success_at still advances), so Stale alone
	// cannot see it — this is the signal that catches a connector stuck
	// incomplete for weeks while reading as fully healthy.
	PartiallyStale bool `json:"partially_stale"`
	// Health is Connector.Health: ok only when the last sync completed, is
	// fresh and left no partial-sync note; in_progress when a budget alone
	// left it partial.
	Health string `json:"health"`
	// PartialCause is Connector.PartialCause: "budget", "unreachable" or "backlog"
	// when a budget alone explains the last sync's partial note, else absent.
	PartialCause string `json:"partial_cause,omitempty"`
	// ExcludedRegions are the AWS regions an admin excluded, and
	// UnreachableRegions those excluded as unreachable: the last successful
	// sync left both out as a known coverage gap (Connector.ExcludedRegions).
	ExcludedRegions    []string `json:"excluded_regions,omitempty"`
	UnreachableRegions []string `json:"unreachable_regions,omitempty"`
	// NotOffered are the reads the collector found not offered where it
	// looked: not applicable, shown as N/A (Connector.NotOffered).
	NotOffered []NotOfferedResponse `json:"not_offered,omitempty"`
	// ScopeReads is when the collection scopes (an AWS region, "global
	// services", a GitHub repository) read longest ago were last read in
	// full, oldest first, at most MaxListedScopeReads; ScopeReadsTotal is how
	// many scopes have been read in full. Only on the list.
	// ScopeReadsUnknown: they could not be read, which is not the same as none.
	ScopeReads        []ScopeReadResponse `json:"scope_reads,omitempty"`
	ScopeReadsTotal   int                 `json:"scope_reads_total,omitempty"`
	ScopeReadsUnknown bool                `json:"scope_reads_unknown,omitempty"`
	// AccountID is the AWS account an enabled AWS connector reads, on the
	// list; AccountUnknown says it could not be resolved, which is not the
	// same as none.
	AccountID             string `json:"account_id,omitempty"`
	AccountUnknown        bool   `json:"account_unknown,omitempty"`
	AWSConnectorID        string `json:"aws_connector_id,omitempty"`
	DiscoverEKS           bool   `json:"discover_eks,omitempty"`
	EKSEndpointAllowCIDRs string `json:"eks_endpoint_allow_cidrs,omitempty"`
	Mode                  string `json:"mode"` // "read_only" | "read_write"
	// DiskScanMode is the agentless disk-scan opt-in: "off" (the default),
	// "existing_snapshots" or "create_snapshots".
	DiskScanMode string `json:"disk_scan_mode"`
	// Environment is the operator's declaration: prod, staging or dev for the
	// whole connector, "" when none; AccountEnvironments per account id.
	Environment         string            `json:"environment"`
	AccountEnvironments map[string]string `json:"account_environments"`
}

// ScopeReadResponse is one scope's last full read.
type ScopeReadResponse struct {
	Scope  string    `json:"scope"`
	ReadAt time.Time `json:"read_at"`
}

type createConnectorRequest struct {
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Config      map[string]string `json:"config"`
	EventSource string            `json:"event_source"`
}

// Create registers a connector. Admin-only (gated by the router).
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var req createConnectorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON"))
		return
	}

	c, err := h.svc.Create(r.Context(), Type(req.Type), req.Name, req.Config, req.EventSource)
	switch {
	case errors.Is(err, ErrInvalidType):
		errs.WriteHTTPError(w, errs.InvalidInput("invalid connector type"))
		return
	case errors.Is(err, ErrMissingName), errors.Is(err, ErrMissingConfig),
		errors.Is(err, ErrInvalidConfig), errors.Is(err, ErrManagedChild):
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	case errors.Is(err, ErrKubernetesScopeConflict):
		errs.WriteHTTPError(w, errs.Conflict(err.Error()))
		return
	case errors.Is(err, ErrNameTaken):
		errs.WriteHTTPError(w, errs.Conflict("a connector of this type already uses that name"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("create connector failed")
		errs.WriteHTTPError(w, errs.Internal("failed to create connector"))
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, ToResponse(c))
}

// List returns connector metadata (no credentials).
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	cs, err := h.svc.List(r.Context(), false)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list connectors failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list connectors"))
		return
	}
	// The scope reads explain a partial sync; failing to read them must not
	// hide the connectors, and is said rather than shown as none.
	reads, readsErr := h.svc.AllScopeReads(r.Context())
	if readsErr != nil {
		log.FromContext(r.Context()).Warn().Err(readsErr).Msg("list connectors: scope reads unreadable")
	}
	accounts, accErr := h.svc.AccountsByConnector(r.Context())
	if accErr != nil {
		log.FromContext(r.Context()).Warn().Err(accErr).Msg("list connectors: accounts unreadable")
	}
	parents, parentErr := h.svc.EKSManagedParents(r.Context())
	if parentErr != nil {
		log.FromContext(r.Context()).Warn().Err(parentErr).Msg("list connectors: managed EKS parents unreadable")
	}
	eksDiscovery, eksErr := h.svc.EKSDiscoveryStates(r.Context())
	if eksErr != nil {
		log.FromContext(r.Context()).Warn().Err(eksErr).Msg("list connectors: EKS discovery settings unreadable")
	}
	out := ListResponses(cs, reads, readsErr, accounts, accErr)
	for i := range out {
		out[i].AWSConnectorID = parents[out[i].ID]
		if st, ok := eksDiscovery[out[i].ID]; ok {
			out[i].DiscoverEKS = st.Enabled
			out[i].EKSEndpointAllowCIDRs = st.AllowCIDRs
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// ListResponses shapes the connector list as GET /api/connectors returns it,
// each connector with its oldest scope reads (readsErr marks them unknown)
// and, for an enabled AWS connector, the account it reads (accountsErr, or
// no account resolved, marks it unknown). MCP list_connectors returns the
// same rows.
func ListResponses(cs []Connector, reads map[string]ScopeReads, readsErr error, accounts map[string]string, accountsErr error) []ConnectorResponse {
	out := make([]ConnectorResponse, len(cs))
	for i, c := range cs {
		out[i] = ToResponse(c)
		out[i].ScopeReadsUnknown = readsErr != nil
		out[i].ScopeReadsTotal = reads[c.ID].Total
		for _, sr := range reads[c.ID].Oldest {
			out[i].ScopeReads = append(out[i].ScopeReads, ScopeReadResponse(sr))
		}
		if accountsErr == nil {
			out[i].AccountID = accounts[c.ID]
		}
		// An enabled AWS connector reads one account: none resolved, whether
		// the lookup failed or its config names none, is unknown, not absent.
		out[i].AccountUnknown = c.Type == TypeAWS && c.Enabled && out[i].AccountID == ""
	}
	return out
}

// TriggerSync enqueues an immediate sync for a connector. Admin-only.
func (h *Handler) TriggerSync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := h.svc.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			errs.WriteHTTPError(w, errs.NotFound("connector not found"))
			return
		}
		log.FromContext(r.Context()).Error().Err(err).Msg("trigger sync: load connector failed")
		errs.WriteHTTPError(w, errs.Internal("failed to trigger sync"))
		return
	}
	// An aws_org connector's "sync" is discovery, which one singleton job runs
	// for every enabled org.
	enqueue := func() error { return h.syncer.EnqueueSync(r.Context(), id) }
	if c.Type == TypeAWSOrg {
		enqueue = func() error { return h.syncer.EnqueueOrgDiscovery(r.Context()) }
	}
	if err := enqueue(); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("trigger sync: enqueue failed")
		errs.WriteHTTPError(w, errs.Internal("failed to trigger sync"))
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// purgeRequest requires the caller to echo the connector's own name back —
// admin role alone gates who can call this endpoint, not what they meant to
// call it on. Purge is strictly more destructive than Delete (which touches
// only the connectors table): it hard-deletes every asset ClickHouse holds for
// the account and resolves every finding on them. A name typo fails closed
// with ErrNameMismatch rather than purging the wrong account's data.
type purgeRequest struct {
	ConfirmName string `json:"confirm_name"`
}

type purgeResponse struct {
	AssetsDeleted    int `json:"assets_deleted"`
	FindingsResolved int `json:"findings_resolved"`
	EdgesDeleted     int `json:"edges_deleted"`
}

// Purge deletes a connector's target account/project from the graph
// entirely — every asset, every open finding on them, then the connector row.
// Admin-only, and gated a second time on the caller echoing the connector's
// own name in the body (see purgeRequest): for an action this destructive,
// the role gate alone is not enough to be confident THIS is the connector the
// caller meant.
func (h *Handler) Purge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := h.svc.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			errs.WriteHTTPError(w, errs.NotFound("connector not found"))
			return
		}
		log.FromContext(r.Context()).Error().Err(err).Msg("purge: load connector failed")
		errs.WriteHTTPError(w, errs.Internal("failed to purge connector"))
		return
	}

	var body purgeRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid request body"))
		return
	}
	if body.ConfirmName != c.Name {
		errs.WriteHTTPError(w, errs.InvalidInput("confirm_name must exactly match the connector's name"))
		return
	}

	result, err := h.svc.PurgeAndDelete(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNoAccountIdentity) {
			errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
			return
		}
		log.FromContext(r.Context()).Error().Err(err).Str("connector_id", id).Msg("purge failed")
		errs.WriteHTTPError(w, errs.Internal("failed to purge connector"))
		return
	}
	log.FromContext(r.Context()).Warn().
		Str("connector_id", id).Str("name", c.Name).
		Int("assets_deleted", result.AssetsDeleted).Int("findings_resolved", result.FindingsResolved).
		Msg("connector purged")
	writeJSON(r.Context(), w, http.StatusOK, purgeResponse(result))
}

// Delete removes a connector. Admin-only (gated by the router).
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	err := h.svc.Delete(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("delete connector failed")
		errs.WriteHTTPError(w, errs.Internal("failed to delete connector"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetMode upgrades or downgrades a connector between read_only and read_write.
// Admin-only (gated by the router). Body: {"mode":"read_write"} or {"mode":"read_only"}.
func (h *Handler) SetMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("invalid request body"))
		return
	}
	mode := Mode(body.Mode)
	if !mode.Valid() {
		errs.WriteHTTPError(w, errs.InvalidInput(`mode must be "read_only" or "read_write"`))
		return
	}
	if err := h.svc.SetMode(r.Context(), r.PathValue("id"), mode); err != nil {
		if errors.Is(err, ErrNotFound) {
			errs.WriteHTTPError(w, errs.NotFound("connector not found"))
			return
		}
		log.FromContext(r.Context()).Error().Err(err).Msg("SetMode failed")
		errs.WriteHTTPError(w, errs.Internal("failed to set mode"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ToResponse is the metadata-only view of a connector.
func ToResponse(c Connector) ConnectorResponse {
	now := time.Now()
	resp := ConnectorResponse{
		ID: c.ID, Type: string(c.Type), Name: c.Name, Enabled: c.Enabled,
		EventSource: c.EventSource, SyncStatus: string(c.SyncStatus),
		SyncError: c.SyncError, LastSyncedAt: c.LastSyncedAt, LastSuccessAt: c.LastSuccessAt,
		Stale:              c.Stale(now, DefaultStaleAfter),
		PartiallyStale:     c.PartiallyStale(DefaultPartialStreakThreshold),
		Health:             string(c.Health(now)),
		PartialCause:       string(c.PartialCause),
		ExcludedRegions:    c.ExcludedRegions,
		UnreachableRegions: c.UnreachableRegions,
		NotOffered:         notOfferedWire(c.NotOffered),
		Mode:               string(c.Mode),
		DiskScanMode:       diskScanModeName(c.DiskScanMode),

		Environment:         string(c.Environment.Default),
		AccountEnvironments: accountEnvironmentsWire(c.Environment.Accounts),
	}
	if c.Type == TypeAWS && c.Config != nil {
		resp.DiscoverEKS = c.Config[ConfigKeyDiscoverEKS] == "true"
		resp.EKSEndpointAllowCIDRs = c.Config[ConfigKeyEKSEndpointAllowCIDRs]
	}
	return resp
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}

// NotOfferedResponse is one read not offered in one region.
type NotOfferedResponse struct {
	Region string `json:"region"`
	What   string `json:"what"`
}

func notOfferedWire(notOffered []NotOffered) []NotOfferedResponse {
	out := make([]NotOfferedResponse, 0, len(notOffered))
	for _, n := range notOffered {
		out = append(out, NotOfferedResponse(n))
	}
	return out
}
