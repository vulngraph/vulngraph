package graphstore

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

func badRequest(w http.ResponseWriter, msg string) {
	errs.WriteHTTPError(w, errs.InvalidInput(msg))
}

// rpcMaxBodyBytes caps an internal RPC request body. The largest legitimate
// one is a neighbours call: a traversal frontier is at most the explore node
// cap (2,000 ids), 4 MiB even at 2 KiB an id. Seeds and Cypher come from
// public API bodies, which serve caps at 1 MiB before they reach the RPC.
const rpcMaxBodyBytes int64 = 8 << 20

// decodeRPCBody decodes a size-capped JSON body into v. It reports whether
// the handler may go on; an oversize body is answered with 413 here.
func decodeRPCBody(w http.ResponseWriter, r *http.Request, v any) (ok bool, err error) {
	return decodeRPCBodyLimit(w, r, v, rpcMaxBodyBytes)
}

// decodeRPCBodyLimit is decodeRPCBody with its own size cap.
func decodeRPCBodyLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) (ok bool, err error) {
	err = json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		errs.WriteHTTPErrorCtx(r.Context(), w, fmt.Sprintf("request body exceeds %d bytes", limit), http.StatusRequestEntityTooLarge)
		return false, err
	}
	return true, err
}

func internalErr(w http.ResponseWriter, err error) {
	errs.WriteHTTPError(w, errs.Internal(err.Error()))
}

// writeQueryError maps a Cypher failure to the problem+json status and
// err_code that explore.EngineRPCRepo decodes back into the same sentinel on the
// serve pod: a rejected query is INVALID_INPUT (400) carrying the engine's
// reason, a query past a resource limit UNPROCESSABLE (422) carrying it, an
// engine timeout TIMEOUT (504); anything else is a 500.
func writeQueryError(w http.ResponseWriter, r *http.Request, err error, msg string) {
	var rej *explore.QueryRejection
	var lim *explore.QueryResourceLimit
	switch {
	case errors.As(err, &rej):
		badRequest(w, rej.Reason)
	case errors.As(err, &lim):
		log.FromContext(r.Context()).Warn().Err(err).Msg(msg)
		errs.WriteHTTPError(w, errs.Unprocessable(lim.Reason))
	case errors.Is(err, explore.ErrQueryTimeout):
		log.FromContext(r.Context()).Warn().Err(err).Msg(msg)
		errs.WriteHTTPError(w, errs.Timeout("graph query timed out"))
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg(msg)
		internalErr(w, err)
	}
}

// Handler exposes the graphstore service over an internal HTTP mux.
// It is mounted on the worker pod's internal listener (port 8090, not Ingress-reachable)
// and called by explore.EngineRPCRepo in the serve pod via safenet.NewInternal.
type Handler struct {
	svc *Service
	// engine names this process in a generation pin (EnrichContextPin).
	engine string
	// enrichLane holds the enrich-context lane's slots.
	enrichLane chan struct{}
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc, engine: newEngineID(), enrichLane: make(chan struct{}, enrichLaneSlots)}
}

// Register mounts all internal graph routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/graph/cypher", h.stamp(h.Cypher))
	mux.HandleFunc("POST /internal/graph/seed", h.stamp(h.Seed))
	mux.HandleFunc("POST /internal/graph/neighbors", h.stamp(h.Neighbors))
	mux.HandleFunc("GET /internal/graph/queries", h.stamp(h.ListQueries))
	// The job workers' batched reads, for a worker that does not hold the
	// graph: one call per enrich page, one per respond blast walk.
	mux.HandleFunc("POST /internal/graph/enrich-context", h.stamp(h.EnrichContext))
	mux.HandleFunc("POST /internal/graph/blast-walk", h.stamp(h.BlastWalk))
	mux.HandleFunc("POST /internal/graph/queries/{name}", h.stamp(h.RunQuery))
	// Readiness: 200 once the initial graph sync has completed; 503 while still
	// loading. Used by the Kubernetes readinessProbe so the serve pod only routes
	// The graph engine traffic after the graph is actually queryable. It is the
	// one route served without the secret, so it carries no build stamp.
	mux.HandleFunc("GET /internal/graph/ready", h.Ready)
	// Liveness: 200 while the process serves the RPC, built or not. The
	// container health check uses it, so a long first build or an emptied
	// estate is never mistaken for a dead process; routing keeps /ready.
	mux.HandleFunc("GET /internal/graph/live", h.Live)
	// Stats: node counts for the serve pod's /api/graph/stats.
	mux.HandleFunc("GET /internal/graph/stats", h.stamp(h.Stats))
	// Health: build state (ready, node count, last build time) for the serve
	// pod's /api/graph/{status,stats}; reads swap-time state, never queries.
	mux.HandleFunc("GET /internal/graph/health", h.stamp(h.Health))
}

// stamp names this engine process, the graph generation it serves and when
// that graph was last built on every response, so a caller reaching several
// engine replicas through one address can report the oldest graph among them
// (explore.EngineBuiltAtHeader). A graph never built sends no build time.
func (h *Handler) stamp(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.svc == nil { // a handler test exercising request validation alone
			next(w, r)
			return
		}
		gen, _ := h.svc.SignalGeneration()
		hdr := w.Header()
		hdr.Set(explore.EngineIDHeader, h.engine)
		hdr.Set(explore.EngineGenerationHeader, strconv.FormatUint(gen, 10))
		hdr.Set(explore.EngineReadyHeader, strconv.FormatBool(h.svc.Ready()))
		if t := h.svc.LastBuiltAt(); !t.IsZero() {
			hdr.Set(explore.EngineBuiltAtHeader, strconv.FormatInt(t.UnixNano(), 10))
		}
		next(w, r)
	}
}

// Live returns 200: the process is up and serving its internal RPC.
func (h *Handler) Live(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

// Ready returns 200 once the in-memory graph has completed its initial sync from
// ClickHouse, 503 otherwise. This prevents the serve pod routing Cypher
// requests to a worker that is still rebuilding its in-memory graph.
func (h *Handler) Ready(w http.ResponseWriter, r *http.Request) {
	if !h.svc.Ready() {
		errs.WriteHTTPError(w, errs.Unavailable("graph not ready"))
		return
	}
	w.WriteHeader(http.StatusOK)
}

type internalStatsResponse struct {
	Assets int64 `json:"assets"`
	Roles  int64 `json:"roles"`
	Repos  int64 `json:"repos"`
}

// Stats returns node counts for the serve pod's /api/graph/stats.
func (h *Handler) Stats(w http.ResponseWriter, r *http.Request) {
	assets, roles, repos, err := h.svc.NodeCounts(r.Context())
	if err != nil {
		internalErr(w, fmt.Errorf("Stats: %w", err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(internalStatsResponse{Assets: assets, Roles: roles, Repos: repos})
}

// internalHealthResponse is the worker's build state. LastBuilt is omitted
// when the graph was never built, so the serve pod cannot read a zero time as
// a build.
type internalHealthResponse struct {
	WorkerCapacity       *worklimit.Status      `json:"worker_capacity,omitempty"`
	WaitingForMigrations *migrationWaitResponse `json:"waiting_for_migrations,omitempty"`
	Ready                bool                   `json:"ready"`
	NodeCount            int64                  `json:"node_count"`
	LastBuilt            *time.Time             `json:"last_built,omitempty"`
	RefreshSeconds       int64                  `json:"refresh_interval_seconds,omitempty"`
}

// Health returns the worker graph's build state for the serve pod.
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	hl, _ := h.svc.GraphHealth(r.Context())
	resp := internalHealthResponse{
		WorkerCapacity: hl.WorkerCapacity,
		Ready:          hl.Ready, NodeCount: hl.NodeCount,
		RefreshSeconds: int64(hl.RefreshInterval / time.Second),
	}
	if t := hl.LastBuiltAt; !t.IsZero() {
		resp.LastBuilt = &t
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// cypherRequest is the body for POST /internal/graph/cypher.
type cypherRequest struct {
	Query    string `json:"query"`
	MaxNodes int    `json:"max_nodes,omitempty"`
	MaxEdges int    `json:"max_edges,omitempty"`
}

// graphResponse is the common response shape — same as the public explore API.
type graphResponse struct {
	Nodes      []explore.Node   `json:"nodes"`
	Edges      []explore.Edge   `json:"edges"`
	Truncated  bool             `json:"truncated"`
	Columns    []string         `json:"columns,omitempty"`
	Rows       []map[string]any `json:"rows,omitempty"`
	ResultRows *int             `json:"result_rows,omitempty"`
}

// Cypher handles POST /internal/graph/cypher.
func (h *Handler) Cypher(w http.ResponseWriter, r *http.Request) {
	var req cypherRequest
	if ok, err := decodeRPCBody(w, r, &req); !ok {
		return
	} else if err != nil {
		badRequest(w, "invalid request body")
		return
	}

	// The parser's length cap, before the guard lexes the text.
	if msg := cypher.LengthRefusal(req.Query); msg != "" {
		badRequest(w, msg)
		return
	}
	// Safety: allowlist read-only Cypher (see graphquery.IsReadOnly). This is
	// defense-in-depth — the service chokepoint validates again.
	if !graphquery.IsReadOnly(req.Query) {
		if kw := graphquery.Forbidden(req.Query); kw != "" {
			badRequest(w, fmt.Sprintf("keyword %q is not permitted: write, DDL and file/IO operations are not allowed via this endpoint", kw))
			return
		}
		badRequest(w, "only single read-only queries are permitted via this endpoint")
		return
	}

	budget := QueryBudget{MaxNodes: req.MaxNodes, MaxEdges: req.MaxEdges}.Clamp()
	res, err := h.svc.RunCypher(r.Context(), req.Query, budget.MaxNodes, budget.MaxEdges)
	if err != nil {
		writeQueryError(w, r, err, "graphstore: cypher failed")
		return
	}

	writeJSON(w, graphResponse{
		Nodes:      coalesceNodes(res.Nodes),
		Edges:      coalesceEdges(res.Edges),
		Truncated:  res.Truncated,
		Columns:    res.Columns,
		Rows:       res.Rows,
		ResultRows: res.ResultRows,
	})
}

// seedRequest is the body for POST /internal/graph/seed.
type seedRequest struct {
	IDs      []string `json:"ids,omitempty"`
	Types    []string `json:"types,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

// Seed handles POST /internal/graph/seed.
func (h *Handler) Seed(w http.ResponseWriter, r *http.Request) {
	var req seedRequest
	if ok, err := decodeRPCBody(w, r, &req); !ok {
		return
	} else if err != nil {
		badRequest(w, "invalid request body")
		return
	}
	if req.Limit <= 0 || req.Limit > 2000 {
		req.Limit = 500
	}
	nodes, err := h.svc.MatchSeed(r.Context(), explore.NodeMatch{
		IDs: req.IDs, Types: req.Types, Provider: req.Provider,
	}, req.Limit)
	if err != nil {
		internalErr(w, err)
		return
	}
	writeJSON(w, graphResponse{Nodes: coalesceNodes(nodes)})
}

// neighborsRequest is the body for POST /internal/graph/neighbors.
type neighborsRequest struct {
	IDs       []string `json:"ids"`
	EdgeTypes []string `json:"edge_types,omitempty"`
	Direction string   `json:"direction,omitempty"` // "out" | "in" | "both"
}

// Neighbors handles POST /internal/graph/neighbors.
func (h *Handler) Neighbors(w http.ResponseWriter, r *http.Request) {
	var req neighborsRequest
	if ok, err := decodeRPCBody(w, r, &req); !ok {
		return
	} else if err != nil {
		badRequest(w, "invalid request body")
		return
	}
	dir := explore.Direction(req.Direction)
	if dir == "" {
		dir = explore.DirectionOut
	}
	edges, nodes, truncated, err := h.svc.Neighbors(r.Context(), req.IDs, req.EdgeTypes, dir)
	if err != nil {
		internalErr(w, err)
		return
	}
	writeJSON(w, graphResponse{
		Nodes:     coalesceNodes(nodes),
		Edges:     coalesceEdges(edges),
		Truncated: truncated,
	})
}

// StartInternalServer starts the internal RPC listener on addr (e.g. ":8090").
// Called from cmd/graph/worker.go. secret is the shared secret required on every
// route except the readiness probe. Empty secret is fail-closed: the listener
// refuses to start unless GRAPH_RPC_INSECURE=true explicitly opts into an
// unauthenticated RPC (dev/docker-compose) — mirroring the BYPASS_AUTH pattern.
// An unauthenticated RPC lets any in-cluster pod query the graph.
func StartInternalServer(ctx context.Context, h interface{ Register(*http.ServeMux) }, addr, secret string) error {
	mux := http.NewServeMux()
	h.Register(mux)
	if secret == "" {
		if os.Getenv("GRAPH_RPC_INSECURE") != "true" {
			return errors.New("graphstore: GRAPH_RPC_SECRET unset — refusing to serve an unauthenticated internal RPC; set the secret or explicitly set GRAPH_RPC_INSECURE=true (dev only)")
		}
		log.FromContext(ctx).Warn().Msg(
			"SECURITY: GRAPH_RPC_INSECURE=true — internal RPC is unauthenticated; any in-cluster pod can query the graph")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("StartInternalServer: listen %s: %w", addr, err)
	}
	srv := newInternalServer(requireRPCSecret(secret, applyRPCScope(mux)))
	// Deferred recover, not cmd/graph's safego: safego is package main and this is
	// a library package. A panic here would kill the whole single-binary worker
	// pod — this goroutine outlives every request, so an unrecovered panic in it is
	// a restart loop, not a degraded subsystem. Same shape as the shutdown watcher
	// in cmd/graph/worker.go, which safego already covers.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.FromContext(ctx).Error().Str("goroutine", "graphstore-rpc-shutdown").
					Interface("panic", r).Msg("background goroutine panicked — recovered, subsystem is now stopped")
			}
		}()
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	log.FromContext(ctx).Info().Str("addr", ln.Addr().String()).Msg("graphstore: internal RPC listening")
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("StartInternalServer: %w", err)
	}
	return nil
}

// Internal RPC server timeouts. The secret check runs only after net/http has
// read the request header, so without a header deadline a client that never
// finishes one holds a goroutine and a socket without knowing the secret. The
// write deadline spans the whole handler, so it outlasts the longest engine
// budget any route runs and the longest the serve pod waits for a reply; a
// shorter one would cut off a legitimate long query mid-response.
const (
	rpcReadHeaderTimeout = 5 * time.Second
	rpcReadTimeout       = 10 * time.Second
	rpcWriteTimeout      = max(defaultQueryTimeout, blastRadiusTimeout,
		explore.EngineRPCTimeout, explore.EngineRPCCypherTimeout) + 10*time.Second
	// Longer than the serve side's idle-connection timeout (safenet, 60s), so
	// the client retires an idle connection before the server closes it under
	// a request that is already on the wire.
	rpcIdleTimeout = 2 * time.Minute
)

func newInternalServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: rpcReadHeaderTimeout,
		ReadTimeout:       rpcReadTimeout,
		WriteTimeout:      rpcWriteTimeout,
		IdleTimeout:       rpcIdleTimeout,
	}
}

// requireRPCSecret enforces the shared secret on every route except the
// readiness and liveness probes (the kubelet cannot send the header). Empty secret =
// enforcement disabled (the startup warning already fired). Constant-time
// compare so a wrong secret can't be timing-probed.
func requireRPCSecret(secret string, next http.Handler) http.Handler {
	if secret == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/graph/ready" || r.URL.Path == "/internal/graph/live" {
			next.ServeHTTP(w, r)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(explore.EngineRPCAuthHeader)), []byte(secret)) != 1 {
			errs.WriteHTTPError(w, errs.Forbidden("internal RPC: invalid or missing auth"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// applyRPCScope limits a request that carries explore.EngineRPCScopeHeader to
// its accounts. A header that does not parse to at least one account is
// refused: answering it from the whole estate would widen the caller's read.
func applyRPCScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, present := r.Header[http.CanonicalHeaderKey(explore.EngineRPCScopeHeader)]
		if !present {
			next.ServeHTTP(w, r)
			return
		}
		var accounts []string
		if len(raw) != 1 || json.Unmarshal([]byte(raw[0]), &accounts) != nil {
			badRequest(w, "invalid account scope")
			return
		}
		scope, ok := estatescope.New(accounts)
		if !ok {
			badRequest(w, "invalid account scope")
			return
		}
		w.Header().Set(explore.EngineRPCScopeAppliedHeader, raw[0])
		next.ServeHTTP(w, r.WithContext(estatescope.With(r.Context(), scope)))
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// queryMeta is the list-queries response shape for a single entry.
type queryMeta struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Params      []string `json:"params,omitempty"`
}

// ListQueries handles GET /internal/graph/queries — returns the named query catalog.
func (h *Handler) ListQueries(w http.ResponseWriter, _ *http.Request) {
	out := make([]queryMeta, len(NamedQueries))
	for i, q := range NamedQueries {
		out[i] = queryMeta{Name: q.Name, Description: q.Description, Params: q.Params}
	}
	writeJSON(w, out)
}

// runQueryRequest is the body for POST /internal/graph/queries/{name}.
type runQueryRequest struct {
	Params   map[string]string `json:"params,omitempty"`
	MaxNodes int               `json:"max_nodes,omitempty"`
	MaxEdges int               `json:"max_edges,omitempty"`
}

// RunQuery handles POST /internal/graph/queries/{name}.
func (h *Handler) RunQuery(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		badRequest(w, "query name required")
		return
	}

	var req runQueryRequest
	if ok, err := decodeRPCBody(w, r, &req); !ok {
		return
	} else if err != nil {
		// Body is optional — params may be empty for queries with no placeholders.
		req = runQueryRequest{}
	}

	res, err := h.svc.RunNamedQuery(r.Context(), name, req.Params)
	if err != nil {
		writeQueryError(w, r, err, "graphstore: named query "+name+" failed")
		return
	}

	writeJSON(w, graphResponse{
		Nodes:     coalesceNodes(res.Nodes),
		Edges:     coalesceEdges(res.Edges),
		Truncated: res.Truncated,
		Columns:   res.Columns,
		Rows:      res.Rows,
	})
}

func coalesceNodes(nodes []explore.Node) []explore.Node {
	if nodes == nil {
		return []explore.Node{}
	}
	return nodes
}

func coalesceEdges(edges []explore.Edge) []explore.Edge {
	if edges == nil {
		return []explore.Edge{}
	}
	return edges
}
