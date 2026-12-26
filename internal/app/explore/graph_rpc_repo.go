package explore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/worklimit"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// EngineRPCAuthHeader is the shared-secret header the serve pod sends and the
// worker's internal RPC verifies. Defined here (the reader side) because the
// import direction is graphstore → explore, never the reverse.
const EngineRPCAuthHeader = "X-Graph-RPC-Auth"

// EngineRPCScopeHeader carries the accounts a request is limited to
// (estatescope) to the worker, as a JSON array of account ids. Absent means
// the whole estate. It can only narrow what the worker answers.
const EngineRPCScopeHeader = "X-Graph-RPC-Accounts"

// EngineRPCScopeAppliedHeader is the worker's echo of the accounts it limited
// a request to. A scoped request whose answer does not carry the same
// accounts is refused, so a proxy or an older worker that drops the request
// header cannot widen the read.
const EngineRPCScopeAppliedHeader = "X-Graph-RPC-Accounts-Applied"

// ErrScopeNotApplied: the worker answered a scoped request without
// confirming it applied the scope.
var ErrScopeNotApplied = errors.New("explore: the graph worker did not confirm the account limit")

// How long the serve pod waits for each kind of internal RPC. The worker's
// RPC server derives its write deadline from these, so raising one here
// cannot cut a reply off on the worker side.
const (
	// EngineRPCTimeout bounds the structured seed/neighbors/stats/health
	// calls: short, because those fall back to ClickHouse when the graph engine is down.
	EngineRPCTimeout = 5 * time.Second
	// EngineRPCCypherTimeout bounds raw Cypher / NL calls: generous, because
	// The graph engine is the only source for Cypher and a read can queue briefly
	// behind worker writes (single-writer).
	EngineRPCCypherTimeout = 25 * time.Second
)

// EngineRPCRepo implements Repo by calling the graphstore internal RPC on the
// worker pod. It is wired into explore.Service in cmd/graph/serve.go when
// GRAPH_RPC_URL is set; otherwise the ClickHouse BFS repo is used as fallback.
type EngineRPCRepo struct {
	baseURL   string
	healthURL string
	secret    string       // GRAPH_RPC_SECRET; sent as EngineRPCAuthHeader when non-empty
	client    *http.Client // EngineRPCTimeout
	cypher    *http.Client // EngineRPCCypherTimeout
	// replicas is the build time each engine replica last reported, so the
	// status shows the oldest graph any of them may be serving.
	replicas *engineReplicas
}

// WithHealthURL routes only health reads to a status service that can reach
// unready workers. Queries retain the ready-endpoint service and the same auth.
func (r *EngineRPCRepo) WithHealthURL(url string) *EngineRPCRepo {
	r.healthURL = strings.TrimSuffix(url, "/")
	return r
}

// NewEngineRPCRepo builds the RPC client. secret is the shared secret for the
// worker's internal RPC; empty sends no auth header (matches a worker with
// enforcement disabled).
func NewEngineRPCRepo(baseURL, secret string) *EngineRPCRepo {
	return &EngineRPCRepo{
		baseURL:  strings.TrimSuffix(baseURL, "/"),
		secret:   secret,
		client:   safenet.NewInternal(EngineRPCTimeout),
		cypher:   safenet.NewInternal(EngineRPCCypherTimeout),
		replicas: newEngineReplicas(),
	}
}

// setAuth adds the shared-secret header when a secret is configured.
func (r *EngineRPCRepo) setAuth(req *http.Request) {
	if r.secret != "" {
		req.Header.Set(EngineRPCAuthHeader, r.secret)
	}
	if scope, ok := estatescope.From(req.Context()); ok {
		accounts, _ := json.Marshal(scope.Accounts())
		req.Header.Set(EngineRPCScopeHeader, string(accounts))
	}
}

func (r *EngineRPCRepo) MatchSeed(ctx context.Context, m NodeMatch, limit int) ([]Node, error) {
	body, _ := json.Marshal(map[string]any{
		"ids": m.IDs, "types": m.Types, "provider": m.Provider, "limit": limit,
	})
	var resp graphResp
	if err := r.post(ctx, r.client, "/internal/graph/seed", body, &resp); err != nil {
		return nil, fmt.Errorf("EngineRPCRepo.MatchSeed: %w", err)
	}
	return resp.Nodes, nil
}

func (r *EngineRPCRepo) Neighbors(ctx context.Context, ids, edgeTypes []string, dir Direction) ([]Edge, []Node, bool, error) {
	body, _ := json.Marshal(map[string]any{
		"ids": ids, "edge_types": edgeTypes, "direction": string(dir),
	})
	var resp graphResp
	if err := r.post(ctx, r.client, "/internal/graph/neighbors", body, &resp); err != nil {
		return nil, nil, false, fmt.Errorf("EngineRPCRepo.Neighbors: %w", err)
	}
	return resp.Edges, resp.Nodes, resp.Truncated, nil
}

// post calls the worker's query service. On a Helm install that service lists
// ready pods only, so a worker waiting for migrations is unreachable here and
// only the status service sees it. When a call fails without a classified
// answer, the worker's health says whether it is waiting, so the caller gets
// that reason instead of a connection error.
func (r *EngineRPCRepo) post(ctx context.Context, client *http.Client, path string, body []byte, out any) error {
	err := r.doPost(ctx, client, path, body, out)
	if err == nil || r.healthURL == "" || !unclassifiedRPCFailure(ctx, err) {
		return err
	}
	if hl, herr := r.GraphHealth(ctx); herr == nil && hl.WaitingForMigrations != nil {
		return fmt.Errorf("RPC %s: %w", path, ErrWaitingForMigrations)
	}
	return err
}

// transportError classifies a call that got no response. A worker that is
// down or restarting refuses or resets the connection, or its name or address
// does not resolve or answer the dial: the engine is unavailable, the same
// answer a proxy's bare 503 gets. A caller that went away, or any other
// failure, is returned as it is.
func transportError(ctx context.Context, path string, err error) error {
	if ctx.Err() != nil {
		return err
	}
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{Reason: "the graph worker refused the connection; it may be restarting"})
	case errors.Is(err, syscall.ECONNRESET):
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{Reason: "the graph worker reset the connection; it may be restarting"})
	case errors.As(err, &dns):
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{Reason: "the graph worker's address does not resolve"})
	case errors.As(err, &op) && op.Op == "dial":
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{Reason: "the graph worker could not be reached"})
	}
	return err
}

// unclassifiedRPCFailure is a failure that says nothing about the query: the
// worker was unreachable or answered a bare 5xx, and the caller is still there.
func unclassifiedRPCFailure(ctx context.Context, err error) bool {
	var rej *QueryRejection
	var lim *QueryResourceLimit
	return ctx.Err() == nil && !errors.As(err, &rej) && !errors.As(err, &lim) &&
		!errors.Is(err, ErrQueryTimeout) && !errors.Is(err, ErrWaitingForMigrations) && !errors.Is(err, ErrScopeNotApplied)
}

// doPost sends one RPC. A 503 from a replica that has not built a graph yet
// is asked once more: behind one address another replica may be ready, and
// only its answer, or a second refusal, is the engine's.
func (r *EngineRPCRepo) doPost(ctx context.Context, client *http.Client, path string, body []byte, out any) error {
	var resp *http.Response
	var req *http.Request
	for attempt := 0; ; attempt++ {
		var err error
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		r.setAuth(req)
		resp, err = client.Do(req)
		if err != nil {
			return transportError(ctx, path, err)
		}
		r.replicas.observe(resp.Header)
		if attempt > 0 || !NotReadyReplica(resp) || ctx.Err() != nil {
			break
		}
		_ = resp.Body.Close()
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return rpcError(path, resp)
	}
	if err := scopeApplied(req, resp); err != nil {
		return fmt.Errorf("RPC %s: %w", path, err)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// scopeApplied checks the worker echoed the accounts a scoped request sent.
func scopeApplied(req *http.Request, resp *http.Response) error {
	sent := req.Header.Get(EngineRPCScopeHeader)
	if sent != "" && resp.Header.Get(EngineRPCScopeAppliedHeader) != sent {
		return ErrScopeNotApplied
	}
	return nil
}

// rpcError decodes the worker's problem+json failure back into the sentinel
// the worker classified it as (graphstore's writeQueryError), keyed on the
// typed err_code rather than the message: a rejected query stays the caller's
// 400, a query past a resource limit its 422, and an engine timeout a
// timeout across the pod boundary.
func rpcError(path string, resp *http.Response) error {
	var p errs.ErrorResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
	switch p.ErrCode {
	case errs.CodeInvalidInput.String():
		return &QueryRejection{Reason: p.Detail}
	case errs.CodeUnprocessable.String():
		return &QueryResourceLimit{Reason: p.Detail}
	case errs.CodeTimeout.String():
		return fmt.Errorf("RPC %s: %w", path, ErrQueryTimeout)
	case errs.CodeUnavailable.String():
		if p.Detail == WaitingForMigrationsMessage {
			return fmt.Errorf("RPC %s: %w", path, ErrWaitingForMigrations)
		}
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{Reason: "the graph worker answered: " + p.Detail})
	}
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		// No problem body: a proxy in front of a worker that is down or restarting.
		return fmt.Errorf("RPC %s: %w", path, &EngineUnavailable{
			Reason: fmt.Sprintf("the graph worker is unreachable (HTTP %d); it may be restarting", resp.StatusCode),
		})
	}
	return fmt.Errorf("RPC %s: HTTP %d", path, resp.StatusCode)
}

// RunCypher implements explore.CypherRunner — forwards to worker's internal Cypher endpoint.
func (r *EngineRPCRepo) RunCypher(ctx context.Context, query string, maxNodes, maxEdges int) (Result, error) {
	body, _ := json.Marshal(map[string]any{
		"query": query, "max_nodes": maxNodes, "max_edges": maxEdges,
	})
	var resp graphResp
	if err := r.post(ctx, r.cypher, "/internal/graph/cypher", body, &resp); err != nil {
		return Result{}, fmt.Errorf("EngineRPCRepo.RunCypher: %w", err)
	}
	return Result(resp), nil
}

type graphResp struct {
	Nodes      []Node           `json:"nodes"`
	Edges      []Edge           `json:"edges"`
	Truncated  bool             `json:"truncated"`
	Columns    []string         `json:"columns"`
	Rows       []map[string]any `json:"rows"`
	ResultRows *int             `json:"result_rows,omitempty"`
}

// rpcStatsResp mirrors graphstore.internalStatsResponse.
type rpcStatsResp struct {
	Assets int64 `json:"assets"`
	Roles  int64 `json:"roles"`
	Repos  int64 `json:"repos"`
}

// rpcHealthResp mirrors graphstore.internalHealthResponse. LastBuilt is absent
// when the worker's graph was never built.
type rpcHealthResp struct {
	WorkerCapacity       *worklimit.Status `json:"worker_capacity,omitempty"`
	WaitingForMigrations *rpcMigrationWait `json:"waiting_for_migrations,omitempty"`
	Ready                bool              `json:"ready"`
	NodeCount            int64             `json:"node_count"`
	LastBuilt            *time.Time        `json:"last_built"`
	RefreshSeconds       int64             `json:"refresh_interval_seconds,omitempty"`
}

// rpcMigrationWait mirrors graphstore.migrationWaitResponse.
type rpcMigrationWait struct {
	Pending []string  `json:"pending"`
	Since   time.Time `json:"since"`
}

// NodeCounts implements explore.NodeStatsProvider via the worker's internal stats endpoint.
func (r *EngineRPCRepo) NodeCounts(ctx context.Context) (assets, roles, repos int64, err error) {
	var s rpcStatsResp
	if err := r.get(ctx, "/internal/graph/stats", &s); err != nil {
		return 0, 0, 0, fmt.Errorf("EngineRPCRepo.NodeCounts: %w", err)
	}
	return s.Assets, s.Roles, s.Repos, nil
}

// GraphHealth implements explore.NodeStatsProvider: the worker's own build state
// (ready, node count, last build time), read without running a query.
func (r *EngineRPCRepo) GraphHealth(ctx context.Context) (GraphHealth, error) {
	var s rpcHealthResp
	if err := r.get(ctx, "/internal/graph/health", &s); err != nil {
		return GraphHealth{WorkerCapacity: unknownWorkerCapacity()}, fmt.Errorf("EngineRPCRepo.GraphHealth: %w", err)
	}
	if s.WaitingForMigrations != nil {
		return GraphHealth{WaitingForMigrations: &MigrationWait{
			Pending: s.WaitingForMigrations.Pending, Since: s.WaitingForMigrations.Since,
		}}, nil
	}
	h := GraphHealth{
		WorkerCapacity: s.WorkerCapacity,
		Ready:          s.Ready, NodeCount: s.NodeCount,
		RefreshInterval: time.Duration(s.RefreshSeconds) * time.Second,
	}
	if s.LastBuilt != nil {
		h.LastBuiltAt = *s.LastBuilt
		// Replicas can be a rebuild apart: report the oldest graph any replica
		// heard from recently may be serving, so staleness is never averaged
		// away by whichever one answered.
		if oldest := r.replicas.oldest(); !oldest.IsZero() && oldest.Before(h.LastBuiltAt) {
			h.LastBuiltAt = oldest
		}
	}
	return h, nil
}

func (r *EngineRPCRepo) get(ctx context.Context, path string, out any) error {
	baseURL := r.baseURL
	if path == "/internal/graph/health" && r.healthURL != "" {
		baseURL = r.healthURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	r.setAuth(req)
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	r.replicas.observe(resp.Header)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	if err := scopeApplied(req, resp); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

func unknownWorkerCapacity() *worklimit.Status {
	return &worklimit.Status{State: "unknown", Reason: "worker capacity status is unavailable"}
}
