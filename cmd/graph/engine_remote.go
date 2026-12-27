package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// remoteEngine reads the graph engine of another worker over the internal RPC
// (GRAPH_RPC_URL, GRAPH_RPC_SECRET), for a worker that does not hold the graph.
// It satisfies the same seams as *graphstore.Service does for the in-process
// adapters: signalGraph, blastCounter, deployGraph, plus blastWalker for
// respond.
//
// An enrich page is read in one call (PreloadGraphPage) and pinned to the
// graph generation that answered it. A call that fails, times out, finds the
// engine not ready, or finds the graph moved since the page was read answers
// as an unavailable engine does in process: ClickHouse where a fallback
// exists, unknown where it does not (internet reach), never 0 or clean.
type remoteEngine struct {
	baseURL string
	secret  string
	enrich  *http.Client // remoteEnrichTimeout
	walk    *http.Client // remoteWalkTimeout
	// observe counts each call that did not answer, by reason; nil is no count.
	observe func(reason string)
}

const (
	// remoteEnrichTimeout bounds one enrich-context call; a call that fails
	// is retried once (Service Connect may route it to another replica). It is
	// above the server's own 2 s deadline (graphstore.EnrichContextDeadline),
	// so a slow read answers as the server's 504, not a client timeout.
	remoteEnrichTimeout = 2500 * time.Millisecond
	// remoteWalkTimeout bounds one respond blast walk.
	remoteWalkTimeout = 5 * time.Second
	// remoteMaxResponseBytes bounds a response read: a page of 128 nodes is a
	// few tens of KiB, a 500-node walk well under a MiB.
	remoteMaxResponseBytes = 4 << 20
	// remoteOtherReplicaAttempts bounds the tries of a pinned read that keeps
	// landing on a sibling replica. Service Connect balances each request on
	// its own, so with two replicas a pinned read misses the one that pinned
	// it half the time; four tries leave one in sixteen to fall back.
	remoteOtherReplicaAttempts = 4
)

// Why a remote call did not answer (graph_enrich_remote_graph_fallbacks_total).
const (
	remoteFallbackUnavailable     = "unavailable"
	remoteFallbackBusy            = "busy"
	remoteFallbackNotReady        = "not_ready"
	remoteFallbackGenerationMoved = "generation_moved"
	remoteFallbackOtherReplica    = "other_replica"
)

var (
	errRemoteNotReady        = errors.New("remote graph engine: not ready")
	errRemoteBusy            = errors.New("remote graph engine: enrich-context lane full")
	errRemoteGenerationMoved = errors.New("remote graph engine: graph generation moved since the page was read")
	errRemoteOtherReplica    = errors.New("remote graph engine: every try reached a replica other than the one the page was read from")
	errRemoteUnavailable     = errors.New("remote graph engine: unavailable")
	errRemotePageUnread      = errors.New("remote graph engine: this page's graph context was not read")
)

func newRemoteEngine(baseURL, secret string, observe func(string)) *remoteEngine {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	enrich, walk := safenet.NewInternal(remoteEnrichTimeout), safenet.NewInternal(remoteWalkTimeout)
	// The secret rides in a custom header, which net/http copies onto a
	// redirect to any host. The engine never redirects; a 3xx is a failure.
	enrich.CheckRedirect, walk.CheckRedirect = noRedirect, noRedirect
	return &remoteEngine{baseURL: strings.TrimRight(baseURL, "/"), secret: secret, enrich: enrich, walk: walk, observe: observe}
}

// Ready is always true: readiness is answered per call, and a not-ready
// engine reads as unknown signals (TryNodeSignals), as a not-ready in-process
// engine does.
func (r *remoteEngine) Ready() bool { return true }

// remotePage is one enrich page's graph context. pin is nil when the page
// read failed: every read on the page then answers as an unavailable engine
// without another call, so a down engine costs a page one call, not one per
// finding.
type remotePage struct {
	mu     sync.Mutex
	pin    *graphstore.EnrichContextPin
	depth  int
	nodes  map[string]graphstore.EnrichNode
	deploy map[string]graphstore.EnrichDeploy
}

type remotePageKey struct{}

func remotePageFrom(ctx context.Context) *remotePage {
	p, _ := ctx.Value(remotePageKey{}).(*remotePage)
	return p
}

// PreloadGraphPage reads the graph context of a page's resources in one call
// (jobs.GraphPagePreloader) and returns ctx carrying it.
func (r *remoteEngine) PreloadGraphPage(ctx context.Context, resourceIDs []string) context.Context {
	page := &remotePage{depth: graphschema.BlastDepthBySeed}
	ids := resourceIDs[:min(len(resourceIDs), graphstore.EnrichContextMaxIDs)]
	resp, err := r.enrichContext(ctx, graphstore.EnrichContextRequest{IDs: ids, BlastDepth: page.depth})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("resources", len(ids)).
			Msg("remote graph engine: page read failed, its graph inputs read ClickHouse or stay unknown")
		return context.WithValue(ctx, remotePageKey{}, page)
	}
	page.pin = &resp.EnrichContextPin
	page.nodes = resp.Nodes
	if page.nodes == nil {
		page.nodes = map[string]graphstore.EnrichNode{}
	}
	page.deploy = map[string]graphstore.EnrichDeploy{}
	return context.WithValue(ctx, remotePageKey{}, page)
}

// node answers id from the page, or reads it alone: pinned to the page's
// generation inside a page, unpinned outside one.
func (r *remoteEngine) node(ctx context.Context, id string, depth int) (graphstore.EnrichNode, error) {
	page := remotePageFrom(ctx)
	req := graphstore.EnrichContextRequest{IDs: []string{id}, BlastDepth: depth}
	if page != nil {
		page.mu.Lock()
		pin, n, ok := page.pin, page.nodes[id], false
		if pin != nil && depth == page.depth {
			_, ok = page.nodes[id]
		}
		page.mu.Unlock()
		if pin == nil {
			return graphstore.EnrichNode{}, errRemotePageUnread
		}
		if ok {
			return n, nil
		}
		req.Pin = pin
	}
	resp, err := r.enrichContext(ctx, req)
	if err != nil {
		return graphstore.EnrichNode{}, err
	}
	n, ok := resp.Nodes[id]
	if !ok {
		return graphstore.EnrichNode{}, fmt.Errorf("remote graph engine: no answer for %q", id)
	}
	if page != nil && depth == page.depth {
		page.mu.Lock()
		page.nodes[id] = n
		page.mu.Unlock()
	}
	return n, nil
}

// TryNodeSignals is the engine's node signals for id. A call that did not
// answer is graphstore.ErrEngineUnavailable, never a node the engine cannot
// place: the exposure and privesc reads fall back to ClickHouse and reach
// stays unknown, as before, but the enrichment fingerprint can tell an
// outage from a node the engine answered it does not hold
// (engineGraphCtx.InternetHopsMeasured), so a restart never re-scores the
// estate twice.
func (r *remoteEngine) TryNodeSignals(ctx context.Context, id string) (graphstore.NodeSignals, error) {
	n, err := r.node(ctx, id, graphschema.BlastDepthBySeed)
	if err != nil {
		return graphstore.NodeSignals{InternetHops: graphstore.ReachUnknown}, fmt.Errorf("TryNodeSignals: %w: %w", graphstore.ErrEngineUnavailable, err)
	}
	if n.Signals == nil {
		return graphstore.NodeSignals{InternetHops: graphstore.ReachUnknown}, fmt.Errorf("TryNodeSignals: remote: %s", n.SignalsError)
	}
	return n.Signals.NodeSignals(), nil
}

// BlastRadiusMeasure is the engine's blast count for seedID. A call that did
// not answer is graphstore.ErrEngineUnavailable, which enrichment answers
// from ClickHouse.
func (r *remoteEngine) BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (int, string, error) {
	n, err := r.node(ctx, seedID, depth)
	if err != nil {
		return 0, "", fmt.Errorf("BlastRadiusMeasure: %w: %w", graphstore.ErrEngineUnavailable, err)
	}
	return n.Blast.Measure()
}

// DeployedWorkloadExposed is the engine's deploys_to exposure for repoIDs,
// pinned to the page's generation inside a page. Any failure is an error,
// which the supply-chain source answers from ClickHouse.
func (r *remoteEngine) DeployedWorkloadExposed(ctx context.Context, repoIDs []string) (anyDeployed, anyExposed bool, err error) {
	if len(repoIDs) == 0 {
		return false, false, errors.New("DeployedWorkloadExposed: no repos")
	}
	// The engine reads at most this many, in order, as it does in process.
	repoIDs = repoIDs[:min(len(repoIDs), graphstore.EnrichContextMaxRepoIDs)]
	key := strings.Join(repoIDs, "\x00")
	page := remotePageFrom(ctx)
	req := graphstore.EnrichContextRequest{RepoSets: [][]string{repoIDs}}
	if page != nil {
		page.mu.Lock()
		pin, d, ok := page.pin, page.deploy[key], false
		if pin != nil {
			_, ok = page.deploy[key]
		}
		page.mu.Unlock()
		if pin == nil {
			return false, false, fmt.Errorf("DeployedWorkloadExposed: %w", errRemotePageUnread)
		}
		if ok {
			return deployAnswer(d)
		}
		req.Pin = pin
	}
	resp, err := r.enrichContext(ctx, req)
	if err != nil {
		return false, false, fmt.Errorf("DeployedWorkloadExposed: %w", err)
	}
	if len(resp.Deploy) != 1 {
		return false, false, errors.New("DeployedWorkloadExposed: remote engine answered no repository set")
	}
	if page != nil {
		page.mu.Lock()
		page.deploy[key] = resp.Deploy[0]
		page.mu.Unlock()
	}
	return deployAnswer(resp.Deploy[0])
}

func deployAnswer(d graphstore.EnrichDeploy) (bool, bool, error) {
	if d.Error != "" {
		return false, false, fmt.Errorf("DeployedWorkloadExposed: remote: %s", d.Error)
	}
	return d.Deployed, d.Exposed, nil
}

// BlastWalk is the retained-adjacency walk, run on the engine (blastWalker).
func (r *remoteEngine) BlastWalk(ctx context.Context, seedID string, maxDepth int) (graphstore.BlastWalk, error) {
	var resp graphstore.BlastWalkResponse
	req := graphstore.BlastWalkRequest{SeedID: seedID, MaxDepth: maxDepth, MaxNodes: engineBlastMaxNodes}
	if err := r.call(ctx, r.walk, "/internal/graph/blast-walk", req, &resp); err != nil {
		return graphstore.BlastWalk{}, fmt.Errorf("BlastWalk: %w", err)
	}
	return resp.Walk(seedID), nil
}

func (r *remoteEngine) enrichContext(ctx context.Context, req graphstore.EnrichContextRequest) (graphstore.EnrichContextResponse, error) {
	var resp graphstore.EnrichContextResponse
	if err := r.call(ctx, r.enrich, "/internal/graph/enrich-context", req, &resp); err != nil {
		return graphstore.EnrichContextResponse{}, fmt.Errorf("enrichContext: %w", err)
	}
	return resp, nil
}

// call posts req and decodes the answer into out. A transport error, a
// timeout, a 5xx other than 503 and 504, or a 503 from a replica that has not
// built a graph (another may have) is retried once. A pinned read that
// reached a sibling replica is asked again, up to remoteOtherReplicaAttempts
// tries, until it reaches the replica that pinned it. Any other 503 (a full
// lane), 504 (the engine's own deadline passed: a retry would wait it out
// again) and 409 (the graph moved) fall back at once.
func (r *remoteEngine) call(ctx context.Context, client *http.Client, path string, req, out any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("RPC %s: %w", path, err)
	}
	for attempt := 1; ; attempt++ {
		retry, err := r.post(ctx, client, path, body, out)
		if err == nil {
			return nil
		}
		limit := 2
		if errors.Is(err, errRemoteOtherReplica) {
			limit = remoteOtherReplicaAttempts
		}
		if !retry || attempt >= limit || ctx.Err() != nil {
			r.count(err)
			return err
		}
	}
}

func (r *remoteEngine) post(ctx context.Context, client *http.Client, path string, body []byte, out any) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("RPC %s: %w", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if r.secret != "" {
		req.Header.Set(explore.EngineRPCAuthHeader, r.secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return true, fmt.Errorf("RPC %s: %w: %w", path, errRemoteUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusServiceUnavailable:
		var p errs.ErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
		if p.Detail == graphstore.EnrichLaneFullMessage {
			return false, fmt.Errorf("RPC %s: %w", path, errRemoteBusy)
		}
		// A replica that has not built a graph yet: another behind the same
		// address may have, so it is asked once more before falling back.
		return explore.NotReadyReplica(resp), fmt.Errorf("RPC %s: %w", path, errRemoteNotReady)
	case resp.StatusCode == http.StatusConflict:
		var p errs.ErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
		if p.Detail == graphstore.EnrichOtherEngineMessage {
			return true, fmt.Errorf("RPC %s: %w", path, errRemoteOtherReplica)
		}
		return false, fmt.Errorf("RPC %s: %w", path, errRemoteGenerationMoved)
	case resp.StatusCode == http.StatusGatewayTimeout:
		return false, fmt.Errorf("RPC %s: %w: HTTP %d", path, errRemoteUnavailable, resp.StatusCode)
	case resp.StatusCode >= 500:
		return true, fmt.Errorf("RPC %s: %w: HTTP %d", path, errRemoteUnavailable, resp.StatusCode)
	default:
		return false, fmt.Errorf("RPC %s: %w: HTTP %d", path, errRemoteUnavailable, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, remoteMaxResponseBytes+1))
	if err != nil {
		return true, fmt.Errorf("RPC %s: %w: %w", path, errRemoteUnavailable, err)
	}
	if len(data) > remoteMaxResponseBytes {
		return false, fmt.Errorf("RPC %s: %w: response exceeds %d bytes", path, errRemoteUnavailable, remoteMaxResponseBytes)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("RPC %s: %w: %w", path, errRemoteUnavailable, err)
	}
	return false, nil
}

func (r *remoteEngine) count(err error) {
	if r.observe == nil {
		return
	}
	switch {
	case errors.Is(err, errRemoteNotReady):
		r.observe(remoteFallbackNotReady)
	case errors.Is(err, errRemoteBusy):
		r.observe(remoteFallbackBusy)
	case errors.Is(err, errRemoteGenerationMoved):
		r.observe(remoteFallbackGenerationMoved)
	case errors.Is(err, errRemoteOtherReplica):
		r.observe(remoteFallbackOtherReplica)
	default:
		r.observe(remoteFallbackUnavailable)
	}
}

// remoteGraphCtx is the enrichment fingerprint's graph context over a remote
// engine: engineGraphCtx's reads, with the page read in one call.
type remoteGraphCtx struct {
	*engineGraphCtx
	remote *remoteEngine
}

func (g remoteGraphCtx) PreloadGraphPage(ctx context.Context, resourceIDs []string) context.Context {
	return g.remote.PreloadGraphPage(ctx, resourceIDs)
}
