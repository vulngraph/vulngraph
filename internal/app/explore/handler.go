package explore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// CypherRunner executes a raw Cypher query (read-only). *graphstore.Service
// satisfies this via its RunCypher method. When nil, the /api/graph/cypher
// endpoint returns 503 (graph engine not available).
type CypherRunner interface {
	RunCypher(ctx context.Context, query string, maxNodes, maxEdges int) (Result, error)
}

// NodeStatsProvider is the graph engine's own account of its size and build
// state, behind GET /api/graph/{status,stats} and MCP get_graph_stats.
// *graphstore.Service (in the worker) and *EngineRPCRepo (serve, over the
// worker RPC) satisfy it. When nil, Status reports not_configured and Stats
// answers 503.
type NodeStatsProvider interface {
	NodeCounts(ctx context.Context) (assets, roles, repos int64, err error)
	GraphHealth(ctx context.Context) (GraphHealth, error)
}

// NamedQueryEntry is a query from the catalog that QueryHealth can probe.
// Defined here to avoid importing graphstore (which imports explore).
type NamedQueryEntry struct {
	Inventory bool
	// GoWalk: the query is answered by a Go walk, and its Query only
	// documents the shape (graphstore.NamedQuery.GoWalk).
	GoWalk bool
	Name   string
	Query  string
	Params []string
}

type Handler struct {
	svc          *Service
	cypher       CypherRunner      // optional; nil when the graph engine is not running
	nodeStats    NodeStatsProvider // optional; nil when no graph engine is configured
	namedQueries []NamedQueryEntry
	examples     []graphschema.Example // worked examples served with the schema
	inventory    InventoryCounter      // nil: a Cypher answer's graph coverage is said to be unchecked
	now          func() time.Time

	// healthMu also serialises probing, so concurrent callers share one run.
	healthMu sync.Mutex
	health   []QueryHealth
	healthAt time.Time
}

// queryHealthTTL is how long one QueryHealth probe run is served before the
// catalog is probed again: a run executes every named query on the engine.
const queryHealthTTL = time.Minute

func NewHandler(svc *Service, cypher CypherRunner) *Handler {
	return &Handler{svc: svc, cypher: cypher, examples: graphschema.CypherExamples(), now: time.Now}
}

// WithExamples sets the worked examples GET /api/graph/schema serves; the
// catalogue alone by default (serve adds the named queries).
func (h *Handler) WithExamples(ex []graphschema.Example) *Handler {
	h.examples = ex
	return h
}

// WithNodeStats wires the NodeStatsProvider behind GET /api/graph/{status,stats}.
func (h *Handler) WithNodeStats(ns NodeStatsProvider) *Handler {
	h.nodeStats = ns
	return h
}

// WithInventoryCounts wires the inventory counts a Cypher answer's graph
// coverage caveat compares the graph with (PrunedCoverage), as MCP run_cypher
// does.
func (h *Handler) WithInventoryCounts(inv InventoryCounter) *Handler {
	h.inventory = inv
	return h
}

// WithNamedQueries registers the named query catalog for QueryHealth probing.
func (h *Handler) WithNamedQueries(qs []NamedQueryEntry) *Handler {
	h.namedQueries = qs
	return h
}

// graphResultResponse is a Result plus whether its nodes' addresses were
// looked up: false means an absent public_ip/domain is unknown, not empty.
type graphResultResponse struct {
	Result
	AddressesKnown bool `json:"addresses_known"`
}

func (h *Handler) withAddresses(ctx context.Context, res Result) graphResultResponse {
	res, known := h.svc.WithAddresses(ctx, res)
	return graphResultResponse{Result: res.NonNil(), AddressesKnown: known}
}

// Query runs a GraphQuerySpec. Route: POST /api/graph/query.
func (h *Handler) Query(w http.ResponseWriter, r *http.Request) {
	var spec GraphQuerySpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be a GraphQuerySpec"))
		return
	}
	res, err := h.svc.Run(r.Context(), spec)
	if errors.Is(err, ErrTooManySteps) {
		errs.WriteHTTPError(w, errs.InvalidInput(fmt.Sprintf("traverse may have at most %d steps", maxTraverseSteps)))
		return
	}
	if errors.Is(err, ErrNoSeed) || errors.Is(err, ErrInvalidSpec) {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	if writeIfGraphUnavailable(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("graph query failed")
		errs.WriteHTTPError(w, errs.Internal("graph query failed"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.withAddresses(r.Context(), res))
}

type translateRequest struct {
	NaturalLanguage string `json:"natural_language"`
}

// Translate turns NL into a query spec (does NOT run it). Route:
// POST /api/graph/translate. Returns the spec for the client to review + submit.
func (h *Handler) Translate(w http.ResponseWriter, r *http.Request) {
	var req translateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON"))
		return
	}
	spec, err := h.svc.Translate(r.Context(), req.NaturalLanguage)
	switch {
	case errors.Is(err, ErrTranslateUnavailable):
		errs.WriteHTTPError(w, errs.InvalidInput("query translation is not configured"))
		return
	case errors.Is(err, ErrNoSeed):
		errs.WriteHTTPError(w, errs.InvalidInput("could not derive a query from that question"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("graph translate failed")
		errs.WriteHTTPError(w, errs.Internal("translation failed"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, spec)
}

// Expand returns a node's neighborhood. Route: GET /api/graph/expand?id=&dir=.
func (h *Handler) Expand(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	dir := Direction(r.URL.Query().Get("dir"))
	res, err := h.svc.ExpandNode(r.Context(), id, r.URL.Query()["edge_type"], dir)
	if errors.Is(err, ErrInvalidSpec) {
		errs.WriteHTTPError(w, errs.InvalidInput("id is required"))
		return
	}
	if writeIfGraphUnavailable(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("graph expand failed")
		errs.WriteHTTPError(w, errs.Internal("graph expand failed"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.withAddresses(r.Context(), res))
}

// cypherRequest is the body for POST /api/graph/cypher.
type cypherRequest struct {
	Query    string `json:"query"`
	MaxNodes int    `json:"max_nodes,omitempty"`
	MaxEdges int    `json:"max_edges,omitempty"`
}

// QueryHealth probes every named query with maxNodes/maxEdges 1 and reports which pass.
// Route: GET /api/graph/queries/health — authenticated (read-only, no data
// returned; probe errors are logged, never echoed). An operator diagnostic: no
// frontend page calls it (Explore marks a library query broken only after the
// user runs it, so page load adds no graph engine load).
//
// Healthy means "probed and did not error". That alone is not enough: a query
// whose rel table is empty parses fine and returns nothing forever, so
// `healthy: true` was reported for the three CIEM queries built on
// CanEscalateTo while zero such edges existed, and for every query traversing
// HasRole/ProtectedBy while those edges were being dropped at the graph engine load.
// Empty is therefore reported separately — a parses-but-can-never-return query
// is a real defect that must be visible, not a pass. Probed distinguishes "we
// checked" from the parameterised entries we cannot check at all, which report
// healthy: false because nothing was measured. A completed run is served for
// queryHealthTTL, so repeated calls do not re-run the catalog on the engine.
func (h *Handler) QueryHealth(w http.ResponseWriter, r *http.Request) {
	results, err := h.QueryHealthReport(r.Context())
	if err != nil {
		errs.WriteHTTPError(w, errs.Unavailable("graph engine not available"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, results)
}

// QueryHealthReport is QueryHealth's answer: the last completed probe of the
// catalog while it is under queryHealthTTL old, else a new one. A cancelled
// caller's run is returned but not kept. ErrEngineUnavailable when no graph
// engine is wired.
func (h *Handler) QueryHealthReport(ctx context.Context) ([]QueryHealth, error) {
	if h.cypher == nil {
		return nil, ErrEngineUnavailable
	}
	h.healthMu.Lock()
	defer h.healthMu.Unlock()
	if h.health == nil || h.now().Sub(h.healthAt) >= queryHealthTTL {
		results := h.probeNamedQueries(ctx)
		if ctx.Err() != nil {
			// a cancelled caller's probes all failed for its own reason
			return results, nil
		}
		h.health, h.healthAt = results, h.now()
	}
	return h.health, nil
}

// QueryHealth is one named query's probe, as GET /api/graph/queries/health.
type QueryHealth struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	Probed  bool   `json:"probed"`
	Empty   bool   `json:"empty,omitempty"`
	Error   string `json:"error,omitempty"`
	// NotProbedReason, beside probed false, says why no probe ran.
	NotProbedReason string `json:"not_probed_reason,omitempty"`
}

// Why a named query was not probed (QueryHealth.NotProbedReason).
const (
	NotProbedInventory = "inventory_backed" // answered from ClickHouse; its Query only documents the pattern
	NotProbedGoWalk    = "go_walk"          // answered by a Go walk; its Query only documents the shape
	NotProbedParams    = "takes_params"     // cannot run without values for its params
)

// notProbedReason is why q cannot be probed through the raw Cypher runner,
// "" when it can.
func notProbedReason(q NamedQueryEntry) string {
	switch {
	case q.Inventory:
		return NotProbedInventory
	case q.GoWalk:
		return NotProbedGoWalk
	case len(q.Params) > 0:
		return NotProbedParams
	}
	return ""
}

func (h *Handler) probeNamedQueries(ctx context.Context) []QueryHealth {
	results := make([]QueryHealth, 0, len(h.namedQueries))
	for _, q := range h.namedQueries {
		if why := notProbedReason(q); why != "" {
			results = append(results, QueryHealth{Name: q.Name, Healthy: false, Probed: false, NotProbedReason: why})
			continue
		}
		// Cap to 1 node via maxNodes — keeps the probe fast without
		// rewriting the query's own LIMIT clause.
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		res, err := h.cypher.RunCypher(probeCtx, q.Query, 1, 1)
		cancel()
		if err != nil {
			// The raw engine error can carry query text and graph internals; it
			// goes to the log, and the caller gets a fixed category.
			log.FromContext(ctx).Warn().Err(err).Str("query", q.Name).Msg("named query health probe failed")
			msg := "probe failed (see server logs)"
			if errors.Is(err, context.DeadlineExceeded) {
				msg = "probe timed out"
			}
			if errors.Is(err, ErrWaitingForMigrations) {
				msg = WaitingForMigrationsMessage
			}
			results = append(results, QueryHealth{Name: q.Name, Healthy: false, Probed: true, Error: msg})
			continue
		}
		// Rows covers the scalar/tabular shape, Nodes the graph shape — a query
		// populates one or the other, so emptiness means neither produced anything.
		empty := len(res.Nodes) == 0 && len(res.Rows) == 0
		results = append(results, QueryHealth{Name: q.Name, Healthy: true, Probed: true, Empty: empty})
	}
	return results
}

// Graph engine states reported by Status.
const (
	graphStateNotConfigured = "not_configured" // no graph engine wired: Cypher answers 503
	graphStateUnknown       = "unknown"        // the engine's build state could not be read; Cypher may still answer
	graphStateNotReady      = "not_ready"      // engine reachable, no non-empty build loaded yet
	graphStateReady         = "ready"          // a built, non-empty graph is serving

	// graphStateWaitingForMigrations: the worker is up but holds before building
	// anything because the database schema is behind the binary.
	graphStateWaitingForMigrations = "waiting_for_migrations"
)

// writeIfGraphUnavailable answers 503 when err says the graph engine could not
// take the call (the worker waits for migrations, or is starting or
// unreachable), and reports whether it did. That is not a failed query: the
// caller learns why, and a page shows unknown rather than an empty graph.
func writeIfGraphUnavailable(w http.ResponseWriter, err error) bool {
	var unavail *EngineUnavailable
	switch {
	case errors.Is(err, ErrWaitingForMigrations):
		errs.WriteHTTPError(w, errs.Unavailable(WaitingForMigrationsMessage))
	case errors.As(err, &unavail):
		errs.WriteHTTPError(w, errs.Unavailable("graph engine unavailable: "+unavail.Reason))
	default:
		return false
	}
	return true
}

// GraphStatus is the JSON shape returned by Status and the MCP get_graph_stats tool. The build fields are
// omitted when the build state is unknown, and the build time when the graph was
// never built: an absent value is unknown, never a fresh build.
type GraphStatus struct {
	WorkerCapacity *worklimit.Status `json:"worker_capacity,omitempty"`
	Ready          bool              `json:"ready"`
	State          string            `json:"state"`
	NodeCount      *int64            `json:"node_count,omitempty"`
	LastBuiltAt    *time.Time        `json:"last_built_at,omitempty"`
	StaleSeconds   *int              `json:"stale_seconds,omitempty"`
	// RefreshIntervalSeconds is how often a current graph's build time
	// advances (one correlate sweep); Behind is whether the build is older
	// than BehindAfterIntervals of them. Both are absent when the cadence or
	// the build time is unknown: an unknown lag is never "not behind".
	RefreshIntervalSeconds *int     `json:"refresh_interval_seconds,omitempty"`
	Behind                 *bool    `json:"behind,omitempty"`
	PendingMigrations      []string `json:"pending_migrations,omitempty"`
}

// BehindAfterIntervals is how many refresh intervals a build may age before it
// reads as behind: a sweep stamps the build when it finishes, so a healthy
// graph ages up to one interval plus the sweep's own run time, and two
// intervals means at least one sweep did not land.
const BehindAfterIntervals = 2

// Status reports whether the graph engine has a built graph to serve.
// Route: GET /api/graph/status — used by the frontend to tell "graph loading"
// (restart, snapshot restore, rebuild) and "no graph engine" apart from "query
// returned empty" (no data matches this pattern). ready is true only when a
// Cypher runner is wired AND its engine reports a completed, non-empty build;
// a wired runner alone says nothing about whether a graph is loaded, so a
// runner with no build-state source is unknown, not not_configured.
func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	if h.cypher == nil {
		writeJSON(r.Context(), w, http.StatusOK, GraphStatus{State: graphStateNotConfigured})
		return
	}
	if h.nodeStats == nil {
		writeJSON(r.Context(), w, http.StatusOK, GraphStatus{State: graphStateUnknown})
		return
	}
	hl, err := h.nodeStats.GraphHealth(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Warn().Err(err).Msg("graph status: graph health unavailable")
		writeJSON(r.Context(), w, http.StatusOK, GraphStatus{State: graphStateUnknown, WorkerCapacity: hl.WorkerCapacity})
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, GraphStatusFromHealth(hl))
}

// GraphStatusFromHealth reports a successfully read build state.
func GraphStatusFromHealth(hl GraphHealth) GraphStatus {
	if hl.WaitingForMigrations != nil {
		return GraphStatus{State: graphStateWaitingForMigrations, PendingMigrations: hl.WaitingForMigrations.Pending}
	}
	resp := GraphStatus{WorkerCapacity: hl.WorkerCapacity, Ready: hl.Ready, State: graphStateNotReady, NodeCount: &hl.NodeCount}
	if hl.Ready {
		resp.State = graphStateReady
	}
	if t := hl.LastBuiltAt; !t.IsZero() {
		built := t.UTC()
		stale := int(time.Since(t).Seconds())
		resp.LastBuiltAt, resp.StaleSeconds = &built, &stale
		if every := int(hl.RefreshInterval / time.Second); every > 0 {
			behind := stale > BehindAfterIntervals*every
			resp.RefreshIntervalSeconds, resp.Behind = &every, &behind
		}
	}
	return resp
}

// statsResponse is the JSON shape returned by Stats. LastRebuilt is null when
// the graph was never built.
type statsResponse struct {
	Nodes       statsNodes `json:"nodes"`
	LastRebuilt *time.Time `json:"last_rebuilt"`
	Ready       bool       `json:"ready"`
}

type statsNodes struct {
	Assets int64 `json:"assets"`
	Roles  int64 `json:"roles"`
	Repos  int64 `json:"repos"`
}

// Stats returns node counts and build state for the graph engine.
// Route: GET /api/graph/stats — auth required, no admin gate. With no graph
// engine configured, or when the engine's build state cannot be read (the
// worker is unreachable or does not serve /internal/graph/health), it answers 503
// rather than zero counts or a guessed readiness.
func (h *Handler) Stats(w http.ResponseWriter, r *http.Request) {
	if h.nodeStats == nil {
		errs.WriteHTTPError(w, errs.Unavailable("graph engine not configured"))
		return
	}
	hl, err := h.nodeStats.GraphHealth(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Warn().Err(err).Msg("graph stats: graph health unavailable")
		errs.WriteHTTPError(w, errs.Unavailable("graph build state unavailable"))
		return
	}
	if hl.WaitingForMigrations != nil {
		errs.WriteHTTPError(w, errs.Unavailable(WaitingForMigrationsMessage))
		return
	}
	assets, roles, repos, err := h.nodeStats.NodeCounts(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("graph stats: node counts failed")
		errs.WriteHTTPError(w, errs.Internal("graph stats unavailable"))
		return
	}
	resp := statsResponse{
		Nodes: statsNodes{Assets: assets, Roles: roles, Repos: repos},
		Ready: hl.Ready,
	}
	if !hl.LastBuiltAt.IsZero() {
		built := hl.LastBuiltAt.UTC()
		resp.LastRebuilt = &built
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// Cypher executes a raw Cypher query and returns {nodes, edges, truncated}.
// The graph engine graphstore backs this; returns 503 when the graph engine is unavailable.
// Route: POST /api/graph/cypher.
func (h *Handler) Cypher(w http.ResponseWriter, r *http.Request) {
	if h.cypher == nil {
		errs.WriteHTTPError(w, errs.Unavailable("graph engine not available"))
		return
	}
	var req cypherRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with a query field"))
		return
	}
	if req.Query == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("query is required"))
		return
	}
	// The parser's length cap, before the guard and the linter lex the text.
	if msg := cypher.LengthRefusal(req.Query); msg != "" {
		errs.WriteHTTPError(w, errs.InvalidInput(msg))
		return
	}
	// A query the read-only guard rejects is the caller's error (400): refuse
	// it here, before spending an engine (or worker RPC) round trip.
	if msg := cypherRejection(req.Query); msg != "" {
		errs.WriteHTTPErrorViolations(w, errs.InvalidInput(msg), lintViolations(req.Query))
		return
	}
	// The endpoint takes no parameter values: a $name the query references is
	// named here, before a worker round trip.
	if msg := cypher.UnboundParameters(req.Query); msg != "" {
		errs.WriteHTTPError(w, errs.InvalidInput(msg))
		return
	}
	maxNodes, maxEdges := CypherCaps(req.MaxNodes, req.MaxEdges)
	res, err := h.cypher.RunCypher(r.Context(), req.Query, maxNodes, maxEdges)
	var rej *QueryRejection
	var lim *QueryResourceLimit
	switch {
	case errors.As(err, &rej):
		// Syntax/binder/catalog errors carry the engine's reason, in-process or
		// across the worker RPC; it can quote only the caller's own query.
		errs.WriteHTTPErrorViolations(w, errs.InvalidInput(rej.Reason), lintViolations(req.Query))
		return
	case errors.As(err, &lim):
		log.FromContext(r.Context()).Warn().Err(err).Msg("graph cypher exceeded a resource limit")
		errs.WriteHTTPError(w, errs.Unprocessable(cypherLimitMessage(lim.Reason)))
		return
	case writeIfGraphUnavailable(w, err):
		return
	case errors.Is(err, ErrQueryTimeout):
		log.FromContext(r.Context()).Warn().Err(err).Msg("graph cypher timed out")
		errs.WriteHTTPError(w, errs.Timeout("graph query timed out; narrow the MATCH or add a LIMIT"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("graph cypher failed")
		errs.WriteHTTPError(w, errs.Internal("graph cypher failed"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, cypherResponse{
		graphResultResponse: h.withAddresses(r.Context(), res),
		Warnings: append(cypherAnswerWarnings(r.Context(), h.svc, h.cypher, req.Query),
			PrunedCoverage(r.Context(), h.inventory, h.cypher, CoverageTypes(req.Query), assetsPageCount)...),
	})
}

// assetsPageCount names where the Explore page's reader counts the inventory
// of a type.
func assetsPageCount(assetType string) string {
	return "the Assets page filtered to type " + assetType
}

// cypherResponse is POST /api/graph/cypher's answer: the result plus what it
// cannot say on its own (cypherAnswerWarnings).
type cypherResponse struct {
	graphResultResponse
	Warnings []string `json:"warnings,omitempty"`
}

// cypherAnswerWarnings are the notes a caller's Cypher answer carries, as
// MCP run_cypher's do: an admin filter cannot match a principal whose admin
// the identity census counts unconfirmed or not established, so the answer
// says how many by reason (or that the census could not be read); and a query naming RunsImage or
// RunsImageAsset says how many of those edges are unconfirmed.
func cypherAnswerWarnings(ctx context.Context, svc *Service, runner CypherRunner, query string) []string {
	var out []string
	if AppliesIAMAdmin(CypherFilterText(query)) {
		if note := svc.UnconfirmedAdmins(ctx).Note(); note != "" {
			out = append(out, note)
		}
	}
	if NamesConfirmedRel(query) {
		if note := UnconfirmedRunsNote(ctx, runner); note != "" {
			out = append(out, note)
		}
	}
	return out
}

// graphSchemaResponse is GET /api/graph/schema: the registry export
// (graph-schema.json's document) and the worked examples.
type graphSchemaResponse struct {
	Schema   json.RawMessage   `json:"schema"`
	Examples []exampleResponse `json:"examples"`
}

type exampleResponse struct {
	ID                string   `json:"id"`
	Title             string   `json:"title"`
	Description       string   `json:"description"`
	Category          string   `json:"category"`
	Cypher            string   `json:"cypher"`
	Params            []string `json:"params,omitempty"`
	RequiresConnector string   `json:"requires_connector,omitempty"`
	Source            string   `json:"source"`
}

// GraphSchema serves the graph schema: the full JSON document with worked
// examples, or with format=digest the agent-sized Markdown digest. The body is
// static per build, so its hash is a strong ETag and If-None-Match answers 304.
// Route: GET /api/graph/schema.
func (h *Handler) GraphSchema(w http.ResponseWriter, r *http.Request) {
	var body []byte
	contentType := "application/json"
	switch format := r.URL.Query().Get("format"); format {
	case "digest":
		body, contentType = []byte(graphschema.Digest()), "text/markdown; charset=utf-8"
	case "", "json":
		schema, err := graphschema.ExportJSON()
		if err != nil {
			log.FromContext(r.Context()).Error().Err(err).Msg("graph schema export failed")
			errs.WriteHTTPError(w, errs.Internal("graph schema export failed"))
			return
		}
		resp := graphSchemaResponse{Schema: schema, Examples: make([]exampleResponse, 0, len(h.examples))}
		for _, ex := range h.examples {
			resp.Examples = append(resp.Examples, exampleResponse(ex))
		}
		if body, err = json.Marshal(resp); err != nil {
			errs.WriteHTTPError(w, errs.Internal("graph schema export failed"))
			return
		}
	default:
		errs.WriteHTTPError(w, errs.InvalidInput(fmt.Sprintf("format %q is not supported: use json or digest", format)))
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, no-cache")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // a failed write is the client's closed connection
}

// lintViolations is the schema linter's account of q, attached to a 400 so
// the caller learns what to change, not only the engine's message. Nil when
// the linter finds nothing.
func lintViolations(q string) *errs.ValidationErrors {
	issues := cypherlint.Lint(q)
	if len(issues) == 0 {
		return nil
	}
	ve := &errs.ValidationErrors{}
	for _, is := range issues {
		ve.AddViolation("query", cypherlint.Summary([]cypherlint.Issue{is}))
	}
	return ve
}

// validateRequest is the body of POST /api/graph/cypher/validate.
type validateRequest struct {
	Query string `json:"query"`
}

// validateIssueResponse is one problem validate found in a query.
type validateIssueResponse struct {
	Pos     int    `json:"pos"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type validateResponse struct {
	OK     bool                    `json:"ok"`
	Errors []validateIssueResponse `json:"errors"`
}

// ValidateCypher checks a Cypher query against the read-only guard and the
// graph schema without running it. Route: POST /api/graph/cypher/validate.
func (h *Handler) ValidateCypher(w http.ResponseWriter, r *http.Request) {
	var req validateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with a query field"))
		return
	}
	if req.Query == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("query is required"))
		return
	}
	if msg := cypher.LengthRefusal(req.Query); msg != "" {
		errs.WriteHTTPError(w, errs.InvalidInput(msg))
		return
	}
	res := cypherlint.Validate(req.Query)
	resp := validateResponse{OK: res.OK, Errors: make([]validateIssueResponse, 0, len(res.Errors))}
	for _, is := range res.Errors {
		resp.Errors = append(resp.Errors, validateIssueResponse(is))
	}
	writeJSON(r.Context(), w, http.StatusOK, resp)
}

// cypherLimitMessage is the detail of a query stopped at a resource limit:
// the engine's reason and what to change.
func cypherLimitMessage(reason string) string {
	return "query exceeded a resource limit: " + reason + " Narrow the MATCH, add a LIMIT, or aggregate fewer values."
}

// cypherRejection explains why the read-only guard refuses q, or returns ""
// when q is acceptable.
func cypherRejection(q string) string {
	if graphquery.IsReadOnly(q) {
		return ""
	}
	if kw := graphquery.Forbidden(q); kw != "" {
		return fmt.Sprintf("keyword %q is not permitted: only read-only queries can run", kw)
	}
	return "only a single read-only query (MATCH/OPTIONAL MATCH/WITH/UNWIND/RETURN) is permitted"
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
