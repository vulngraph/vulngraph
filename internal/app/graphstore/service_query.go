package graphstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// ─── Query timeouts ───────────────────────────────────────────────────────────

const (
	// defaultQueryTimeout caps ordinary Cypher queries (named queries, RunCypher).
	// Prevents a runaway traversal from holding the graph engine read pool indefinitely.
	defaultQueryTimeout = explore.CypherQueryTimeout

	// blastRadiusTimeout is used for known-expensive blast_radius* named queries
	// that fan out across many hops. 3× the default gives headroom without
	// blocking the pool as long as a hung query would.
	blastRadiusTimeout = 30 * time.Second
)

// ─── Query methods ────────────────────────────────────────────────────────────

// MatchSeed implements explore.Repo.MatchSeed.
func (s *Service) MatchSeed(ctx context.Context, m explore.NodeMatch, limit int) ([]explore.Node, error) {
	var nodes []explore.Node
	err := s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		var e error
		nodes, e = matchSeed(q, m.IDs, m.Types, m.Provider, limit)
		return e
	})
	return nodes, err
}

// Neighbors implements explore.Repo.Neighbors.
func (s *Service) Neighbors(ctx context.Context, ids, edgeTypes []string, dir explore.Direction) ([]explore.Edge, []explore.Node, bool, error) {
	var edges []explore.Edge
	var nodes []explore.Node
	var truncated bool
	err := s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		var e error
		edges, nodes, truncated, e = neighbors(q, ids, edgeTypes, string(dir), DefaultBudget)
		return e
	})
	return edges, nodes, truncated, err
}

// RunCypherBudget executes raw Cypher with an explicit budget struct.
//
// Read-only enforcement lives HERE, at the service chokepoint, not only in the
// worker RPC handler: in-process callers in the worker (saved-query runs) are
// wired straight to this Service, bypassing the RPC handler's guard. Validating here means every transport rejects writes, so an
// authenticated user cannot DETACH DELETE / SET the graph via the public
// /api/graph/cypher endpoint.
func (s *Service) RunCypherBudget(ctx context.Context, query string, budget QueryBudget) (explore.Result, error) {
	// The parser's length cap, applied before the read-only checks lex the
	// text: a multi-megabyte query is refused in constant time.
	if msg := cypher.LengthRefusal(query); msg != "" {
		return explore.Result{}, fmt.Errorf("RunCypherBudget: %w", &explore.QueryRejection{Reason: msg})
	}
	if !graphquery.IsReadOnly(query) {
		reason := "only single read-only queries are permitted"
		if kw := graphquery.Forbidden(query); kw != "" {
			reason = fmt.Sprintf("keyword %q is not permitted", kw)
		}
		return explore.Result{}, fmt.Errorf("RunCypherBudget: %w: %w", ErrReadOnly, &explore.QueryRejection{Reason: reason})
	}
	// Caller-supplied Cypher carries no parameter values, so a reference to
	// one ($id in a pasted named query) is the caller's error, named before
	// the engine runs, never a 500.
	if msg := cypher.UnboundParameters(query); msg != "" {
		return explore.Result{}, fmt.Errorf("RunCypherBudget: %w", &explore.QueryRejection{Reason: msg})
	}
	if graphquery.ReferencesLabels(query, NodePackage, RelRunsPackage, RelDependsOn) {
		return explore.Result{}, &explore.QueryRejection{Reason: "package inventory is queried on demand; use a package named query or the structured graph query/expand API"}
	}
	var res explore.Result
	err := s.withCypher(ctx, func(q GraphQuerier) error {
		var e error
		res, e = execCypher(q, query, budget.Clamp())
		return e
	})
	// Running out of time waiting for a connection, or before the engine's own
	// timeout fired, is the same outcome to the caller as an engine interrupt.
	if errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, explore.ErrQueryTimeout) {
		err = fmt.Errorf("%w: %w", explore.ErrQueryTimeout, err)
	}
	return res, err
}

// BlastRadiusCount walks one immutable topology snapshot, capped at 500 nodes.
// The retained adjacency has the same labels, relationships and attacker
// directions as the native walk, without preparing a query for every hop.
func (s *Service) BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, scoped := estatescope.From(ctx); scoped {
		return 0, fmt.Errorf("BlastRadiusCount: %w", ErrScopeUnsupported)
	}
	s.mu.RLock()
	open := s.db != nil
	adj := s.blastAdj.Load()
	s.mu.RUnlock()
	if !open {
		return 0, ErrEngineUnavailable
	}
	if adj != nil {
		m, loaded := adj.meta[seedID]
		if !loaded {
			return 0, ErrBlastSeedMissing
		}
		// A type no walk can leave counts zero by construction, and zero
		// reads as "touches nothing".
		if err := engineBlastSeed(m.typ, seedID); err != nil {
			return 0, fmt.Errorf("BlastRadiusCount: %w", err)
		}
		n, err := adj.count(ctx, seedID, seedDepth(depth, m.typ))
		return confirmedCount(n, onlySentinelsAsUnwalkable(err, m.typ))
	}
	var count int
	err := s.withRead(ctx, blastRadiusTimeout, func(q GraphQuerier) error {
		typ, err := blastSeedType(q, seedID)
		if err != nil {
			return err
		}
		if err := engineBlastSeed(typ, seedID); err != nil {
			return err
		}
		count, err = blastRadiusCount(q, seedID, seedDepth(depth, typ))
		return onlySentinelsAsUnwalkable(err, typ)
	})
	return confirmedCount(count, err)
}

// BlastRadiusMeasure is BlastRadiusCount with the count's lower-bound reason
// (asset.BlastLowerBound over the nodes the walk holds), "" when the walk
// models every grant it holds. Only the retained adjacency knows the types of
// what it reached: before one is built the seed is reported missing, so
// ClickHouse, whose walk hydrates every type, answers instead.
func (s *Service) BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (int, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if _, scoped := estatescope.From(ctx); scoped {
		return 0, "", fmt.Errorf("BlastRadiusMeasure: %w", ErrScopeUnsupported)
	}
	s.mu.RLock()
	open := s.db != nil
	adj := s.blastAdj.Load()
	s.mu.RUnlock()
	if !open {
		return 0, "", ErrEngineUnavailable
	}
	if adj == nil {
		return 0, "", fmt.Errorf("BlastRadiusMeasure: no retained adjacency yet: %w", ErrBlastSeedMissing)
	}
	m, loaded := adj.meta[seedID]
	if !loaded {
		return 0, "", ErrBlastSeedMissing
	}
	if err := engineBlastSeed(m.typ, seedID); err != nil {
		return 0, "", fmt.Errorf("BlastRadiusMeasure: %w", err)
	}
	n, lowerBound, err := adj.measure(ctx, seedID, seedDepth(depth, m.typ))
	n, err = confirmedCount(n, onlySentinelsAsUnwalkable(err, m.typ))
	if err != nil {
		return 0, "", err
	}
	return n, lowerBound, nil
}

// confirmedCount hands ClickHouse (ErrBlastSeedMissing) every engine count
// that may be short, as engineBlastProvider does: a walk through a node that
// lost a neighbour to filterEngineAssets is a lower bound, and a zero is
// "touches nothing" only if the pruned topology agrees, which ClickHouse
// confirms.
func confirmedCount(n int, err error) (int, error) {
	switch {
	case errors.Is(err, errPrunedReach):
		return 0, fmt.Errorf("BlastRadiusCount: %w: %w", ErrBlastSeedMissing, err)
	case err != nil:
		return 0, err
	case n == 0:
		return 0, fmt.Errorf("BlastRadiusCount: %w: a zero must be confirmed by ClickHouse", ErrBlastSeedMissing)
	}
	return n, nil
}

// onlySentinelsAsUnwalkable reports a walk that reached only sentinels as
// the seed's unmeasured blast radius (asset.BlastOnlySentinels).
func onlySentinelsAsUnwalkable(err error, assetType string) error {
	if errors.Is(err, errOnlySentinels) {
		return fmt.Errorf("BlastRadiusCount: %w", asset.BlastOnlySentinels(assetType))
	}
	return err
}

// seedDepth resolves graphschema.BlastDepthBySeed to the seed's own depth.
func seedDepth(depth int, assetType string) int {
	if depth <= 0 {
		return graphschema.BlastDepthFor(assetType)
	}
	return depth
}

// RunCypher implements explore.CypherRunner: executes raw Cypher with simple
// integer budget parameters (max_nodes, max_edges).
func (s *Service) RunCypher(ctx context.Context, query string, maxNodes, maxEdges int) (explore.Result, error) {
	queryCtx, cancel := context.WithTimeout(ctx, defaultQueryTimeout)
	defer cancel()
	return s.RunCypherBudget(queryCtx, query, QueryBudget{MaxNodes: maxNodes, MaxEdges: maxEdges}.Clamp())
}

// countInventoryAssets counts the Asset nodes that are inventory: the internet
// and wildcard-secret sentinels share the label but are seeded by the load,
// not collected, so counting them makes the parts exceed the graph's node
// count (NodeCount, the loaded assets).
const countInventoryAssets = `MATCH (n:Asset) WHERE n.id <> '` + InternetNodeID + `' AND n.id <> '` + secretWildcardID + `' RETURN count(n) AS c LIMIT 1`

// NodeCounts returns the count of Asset, IamRole, and Repo nodes in the graph,
// the Asset count without the seeded sentinels (countInventoryAssets).
// Called by the explore handler's GET /api/graph/stats endpoint.
func (s *Service) NodeCounts(ctx context.Context) (assets, roles, repos int64, err error) {
	err = s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		for _, entry := range []struct {
			query string
			dst   *int64
		}{
			{countInventoryAssets, &assets},
			{`MATCH (n:IamRole) RETURN count(n) AS c LIMIT 1`, &roles},
			{`MATCH (n:Repo) RETURN count(n) AS c LIMIT 1`, &repos},
		} {
			res, qErr := q.Query(entry.query, nil)
			if qErr != nil {
				return fmt.Errorf("NodeCounts: %w", qErr)
			}
			n, cErr := scanCount(res)
			res.Close()
			if cErr != nil {
				return fmt.Errorf("NodeCounts %q: %w", entry.query, cErr)
			}
			*entry.dst = n
		}
		return nil
	})
	return assets, roles, repos, err
}

// scanCount reads the single `c` column of a count query. A missing row, a row
// or map error, or an unexpected type is an error: a count of 0 must mean the
// engine counted zero, never that the read failed.
func scanCount(res ResultRows) (int64, error) {
	if !res.HasNext() {
		return 0, errors.New("count query returned no row")
	}
	vals, err := res.Next()
	if err != nil {
		return 0, fmt.Errorf("count row: %w", err)
	}
	m := rowMap(res.Columns(), vals)
	switch v := m["c"].(type) {
	case int64:
		return v, nil
	case int32:
		return int64(v), nil
	case float64:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("count column has type %T", m["c"])
	}
}

// RunNamedQuery executes a pre-built named query from the NamedQueries catalog.
// Params are validated (ID-safe chars only) and substituted into the template.
// Named queries are curated to return graph shape; a scalar one returns beside
// its node (a reach count, an expired flag) comes back in Rows, keyed by the
// node's id, so the value its description promises is not dropped.
func (s *Service) RunNamedQuery(ctx context.Context, name string, params map[string]string) (explore.Result, error) {
	var q *NamedQuery
	for i := range NamedQueries {
		if NamedQueries[i].Name == name {
			q = &NamedQueries[i]
			break
		}
	}
	if q == nil {
		return explore.Result{}, fmt.Errorf("graphstore: unknown query %q", name)
	}
	if q.Inventory {
		return s.runInventoryQuery(ctx, name, params)
	}

	// blast_radius and full_blast_radius_3hop are Go-orchestrated — see
	// runBlastRadiusNamedQuery (repo_cypher.go) for why.
	if handled, ns, es, tr, rerr := s.runBlastRadiusNamedQuery(ctx, name, params); handled {
		return explore.Result{Nodes: ns, Edges: es, Truncated: tr}, rerr
	}

	cypher, err := substituteParams(q.Name, q.Query, q.Params, params)
	if err != nil {
		return explore.Result{}, err
	}

	var res explore.Result
	err = s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		var e error
		res, e = execCypher(q, cypher, HardBudget)
		return e
	})
	out := explore.Result{Nodes: res.Nodes, Edges: res.Edges, Truncated: res.Truncated}
	if len(res.Rows) > 0 {
		out.Columns, out.Rows = res.Columns, res.Rows
	}
	return out, err
}

// substituteParams replaces $name placeholders in a query template with
// caller-supplied values, validating each value is ID-safe before substitution.
// queryName is used only in error messages to help callers identify which query
// requires the missing parameter.
func substituteParams(queryName, query string, required []string, provided map[string]string) (string, error) {
	for _, name := range required {
		val, ok := provided[name]
		if !ok || val == "" {
			gotKeys := paramKeyList(provided)
			if gotKeys == "" {
				gotKeys = "none"
			}
			return "", fmt.Errorf("graphstore: query %q requires param %q, got: %s", queryName, name, gotKeys)
		}
		if !safeQueryParam(val) {
			return "", fmt.Errorf("graphstore: param %q contains unsafe characters in query %q", name, queryName)
		}
		query = replaceQueryParam(query, name, val)
	}
	return query, nil
}

// paramKeyList returns a comma-separated list of keys in m, or empty string
// when m is nil/empty. Used to build human-readable "got: key1, key2" error messages.
func paramKeyList(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Sort for deterministic output (aids tests and error messages).
	sortStrings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(k)
	}
	return b.String()
}

// sortStrings is a minimal insertion sort so graphstore needn't import "sort".
func sortStrings(ss []string) {
	for i := 1; i < len(ss); i++ {
		key := ss[i]
		j := i - 1
		for j >= 0 && ss[j] > key {
			ss[j+1] = ss[j]
			j--
		}
		ss[j+1] = key
	}
}

// safeQueryParam validates that a query parameter value is safe for literal
// substitution into a Cypher query (no Cypher metacharacters).
func safeQueryParam(v string) bool {
	for _, c := range v {
		if !isIDChar(c) {
			return false
		}
	}
	return len(v) > 0
}

func isIDChar(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == ':' || c == '/' || c == '_' ||
		c == '-' || c == '.' || c == '@'
}

func replaceQueryParam(query, name, val string) string {
	placeholder := "$" + name
	var b strings.Builder
	for i := 0; i < len(query); {
		if i+len(placeholder) <= len(query) && query[i:i+len(placeholder)] == placeholder {
			b.WriteByte('\'')
			b.WriteString(val)
			b.WriteByte('\'')
			i += len(placeholder)
		} else {
			b.WriteByte(query[i])
			i++
		}
	}
	return b.String()
}

// IsExposedEdge reports whether id has an ExposedToInternet edge.
func (s *Service) IsExposedEdge(ctx context.Context, id string) (bool, error) {
	var exposed bool
	err := s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		var e error
		exposed, e = internetReachable(q, id)
		return e
	})
	return exposed, err
}

// NodeSignals returns the finding-derived signal columns for an asset: whether
// it is internet-exposed, its highest finding score, and its privilege-escalation
// finding count. These are pre-computed during the graph engine sync from the finding rollup
// so this is a single in-memory point lookup with no ClickHouse reads.
// Returns zero-values when the node is not found (best-effort).
//
// Results are cached in nodeSignalsCache for the lifetime of the current graph.
// This eliminates redundant the graph engine mutex serialisation when the same resourceID is
// looked up multiple times per finding enrichment (fingerprint + AttackPaths +
// ToxicCombo all call this for the same ID). Cache is cleared on SyncFromSources.
//
// Uses nodeSignalByID (an id point lookup on Asset, then IamRole) rather than
// matchSeed, which runs one query for every seedable label.
func (s *Service) NodeSignals(ctx context.Context, id string) (NodeSignals, error) {
	if v, ok := s.nodeSignalsCache.Load(id); ok {
		return s.servedReach(v.(NodeSignals)), nil
	}
	sig := NodeSignals{InternetHops: ReachUnknown}
	found := false
	err := s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		n, ok, err := nodeSignalByID(q, id)
		if err != nil || !ok {
			return err
		}
		found = true
		sig = NodeSignals{
			Exposed:      n.Exposed,
			HasKEV:       n.HasKEV,
			Exploitable:  n.Exploitable,
			ToxicCombo:   n.ToxicCombo,
			MaxScore:     n.MaxScore,
			PrivescCount: n.PrivescCount,
			InternetHops: n.InternetHops.Value(),
		}
		return nil
	})
	// A node the graph does not hold is not cached. The signal cache is rebuilt
	// by clearing and refilling it, and an "unknown" stored by a reader that
	// missed in between would outlive the real value until the next rebuild.
	if err == nil && found {
		s.nodeSignalsCache.Store(id, sig)
	}
	return s.servedReach(sig), err
}

// TryNodeSignals is the non-blocking variant of NodeSignals: it returns
// ErrPoolBusy immediately when every graph engine connection is in use, instead of
// blocking. The enrichment fingerprint path uses it so 16 enrich workers can't
// saturate the 8-connection pool and stall the enrich queue for minutes — on
// ErrPoolBusy the caller falls back to ClickHouse (authoritative anyway). Cache
// hits (the common case post-sync) never touch the pool.
func (s *Service) TryNodeSignals(ctx context.Context, id string) (NodeSignals, error) {
	if v, ok := s.nodeSignalsCache.Load(id); ok {
		return s.servedReach(v.(NodeSignals)), nil
	}
	sig := NodeSignals{InternetHops: ReachUnknown}
	found := false
	err := s.withTryRead(ctx, func(q GraphQuerier) error {
		n, ok, err := nodeSignalByID(q, id)
		if err != nil || !ok {
			return err
		}
		found = true
		sig = NodeSignals{
			Exposed:      n.Exposed,
			HasKEV:       n.HasKEV,
			Exploitable:  n.Exploitable,
			ToxicCombo:   n.ToxicCombo,
			MaxScore:     n.MaxScore,
			PrivescCount: n.PrivescCount,
			InternetHops: n.InternetHops.Value(),
		}
		return nil
	})
	// A node the graph does not hold is not cached. The signal cache is rebuilt
	// by clearing and refilling it, and an "unknown" stored by a reader that
	// missed in between would outlive the real value until the next rebuild.
	if err == nil && found {
		s.nodeSignalsCache.Store(id, sig)
	}
	return s.servedReach(sig), err
}

// DeployedWorkloadExposed checks whether any workload deployed from the given
// repo IDs is internet-exposed. A repo deploys to a k8s workload via the
// DeploysTo rel (Repo→K8sWorkload) OR to a managed service (ECS/Lambda/Cloud
// Run/Azure WebApp) via DeploysToService (Repo→Asset) — buildEdgeRows reroutes
// non-k8s deploy_to edges to the latter. Both must be checked, or serverless
// deploy targets are silently missed (the CH fallback sees both because the raw
// edge_type is deploys_to for either). Two separate queries so the second is
// skipped once the first finds an exposed workload.
func (s *Service) DeployedWorkloadExposed(ctx context.Context, repoIDs []string) (anyDeployed, anyExposed bool, err error) {
	if !s.synced.Load() || len(repoIDs) == 0 {
		return false, false, fmt.Errorf("graph engine not ready or no repos")
	}
	err = s.withRead(ctx, defaultQueryTimeout, func(q GraphQuerier) error {
		ids := repoIDs
		if len(ids) > maxQueryItems {
			ids = ids[:maxQueryItems]
		}
		idList := make([]any, len(ids))
		for i, id := range ids {
			idList[i] = id
		}
		scan := func(query string) error {
			res, qErr := q.Query(query, map[string]any{"ids": idList})
			if qErr != nil {
				return qErr
			}
			defer res.Close()
			cols := res.Columns()
			for res.HasNext() {
				// A row the engine failed to read ends the scan; a value that
				// failed to convert reads as absent.
				vals, rowErr := res.Next()
				if rowErr != nil && vals == nil {
					break
				}
				m := rowMap(cols, vals)
				if strVal(m["wid"]) != "" {
					anyDeployed = true
					if intVal(m["wexposed"]) != 0 {
						anyExposed = true
						return nil // short-circuit this query
					}
				}
			}
			return nil
		}
		if qErr := scan(`MATCH (r:Repo)-[:DeploysTo]->(w:K8sWorkload) WHERE r.id IN $ids RETURN w.id AS wid, w.exposed AS wexposed LIMIT 200`); qErr != nil {
			return qErr
		}
		if anyExposed {
			return nil
		}
		return scan(`MATCH (r:Repo)-[:DeploysToService]->(w:Asset) WHERE r.id IN $ids RETURN w.id AS wid, w.exposed AS wexposed LIMIT 200`)
	})
	return
}
