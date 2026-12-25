package graphstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

const blastSeedLabelQuery = `MATCH (n) WHERE n.id = $id RETURN label(n) LIMIT 1`

// blastSeedType reads the asset type of a loaded seed: its type column on a
// label that has one, or else the label's single asset type
// (TestBlastSeedTypeLabelsWithoutATypeColumnHoldOneType pins that each such
// label holds one). ErrBlastSeedMissing when the seed is not loaded.
func blastSeedType(q GraphQuerier, seedID string) (string, error) {
	label, present, err := firstString(q, blastSeedLabelQuery, seedID)
	if err != nil {
		return "", err
	}
	if !present {
		return "", ErrBlastSeedMissing
	}
	n, ok := graphschema.NodeLabelByName(label)
	if !ok {
		return "", nil
	}
	if labelHasTypeColumn(n) {
		typ, _, err := firstString(q, "MATCH (n:"+graphschema.CypherLabel(label)+") WHERE n.id = $id RETURN n.type LIMIT 1", seedID)
		return typ, err
	}
	if len(n.AssetTypes) > 0 {
		return n.AssetTypes[0], nil
	}
	return "", nil
}

func labelHasTypeColumn(n graphschema.NodeLabel) bool {
	for _, p := range n.Props {
		if p.Name == "type" {
			return true
		}
	}
	return false
}

// engineBlastSeed says whether a seed of this type can be measured at all:
// a *asset.BlastUnwalkableError when no walk can leave it.
func engineBlastSeed(assetType, id string) error {
	return asset.BlastUnwalkable(assetType, id)
}

// firstString reads the first column of the first row, if there is one.
func firstString(q GraphQuerier, query, id string) (string, bool, error) {
	rows, err := q.Query(query, map[string]any{"id": id})
	if err != nil {
		return "", false, fmt.Errorf("firstString: %w", err)
	}
	defer rows.Close()
	if !rows.HasNext() {
		return "", false, nil
	}
	vals, err := rows.Next()
	if err != nil {
		return "", false, fmt.Errorf("firstString: %w", err)
	}
	if len(vals) == 0 {
		return "", true, nil
	}
	return strVal(vals[0]), true, nil
}

// runBlastRadiusNamedQuery dispatches "blast_radius" and "full_blast_radius_3hop"
// to blastRadiusGraph instead of executing their catalog Query string: that
// string seeds only the generic Asset label (MATCH (seed:Asset {id: $id})),
// which returns empty for any k8s_*/subnet seed id — the same class of gap
// matchSeed already fixes for structured GraphQuerySpec seeding. The Query
// field stays on both catalog entries as documentation of the approximated
// shape, not executed text. handled=false means the caller should fall
// through to the generic substituteParams→execCypher path for any other
// query name.
func (s *Service) runBlastRadiusNamedQuery(ctx context.Context, name string, params map[string]string) (handled bool, nodes []explore.Node, edges []explore.Edge, truncated bool, err error) {
	if name != "blast_radius" && name != "full_blast_radius_3hop" {
		return false, nil, nil, false, nil
	}
	id, ok := params["id"]
	if !ok || id == "" || !graphquery.SafeParamValue(id) {
		return true, nil, nil, false, fmt.Errorf("graphstore: query %q requires param %q", name, "id")
	}
	hops := 1
	if name == "full_blast_radius_3hop" {
		hops = 3
	}
	// The deadline bounds the whole multi-query walk; blastRadiusTimeout passed
	// to withRead additionally bounds each engine query.
	queryCtx, cancel := context.WithTimeout(ctx, blastRadiusTimeout)
	defer cancel()
	var res explore.Result
	runErr := s.withRead(queryCtx, blastRadiusTimeout, func(q GraphQuerier) error {
		var e error
		res, e = blastRadiusGraph(q, id, hops, HardBudget)
		return e
	})
	return true, res.Nodes, res.Edges, res.Truncated, runErr
}

// execCypher runs a validated Cypher query and maps the result to explore types.
// It handles Node and Relationship columns (graph shape) AND scalar/tabular
// columns (aggregates like count/sum, or bare-property RETURNs) — the latter are
// collected into Result.Rows/Columns so "how many …?" queries return a value
// instead of an empty graph. Columns keep the engine's RETURN order.
//
// QueryUntrusted refuses the query unless the engine itself plans it as
// read-only. graphquery.IsReadOnly stays the primary gate (it also blocks IO
// such as LOAD FROM and EXPORT DATABASE, which an engine may count as reads);
// that check means a guard/lexer divergence cannot turn into a write.
func execCypher(q GraphQuerier, query string, budget QueryBudget) (explore.Result, error) {
	res, err := q.QueryUntrusted(query, cypherResultBudget)
	if err != nil {
		if errors.Is(err, ErrReadOnly) {
			return explore.Result{}, fmt.Errorf("execCypher: %w", err)
		}
		return explore.Result{}, fmt.Errorf("execCypher [%.120s...]: %w", query, err)
	}
	defer res.Close()
	cols := res.Columns()

	seenNodes := map[string]bool{}
	nodeByInternalID := map[explore.ElementID]string{} // engine-internal ID → asset ID
	var nodes []explore.Node
	var edges []explore.Edge
	// ends[i] are edges[i]'s endpoints, resolved once every row is read.
	var ends [][2]explore.ElementID
	var rows []map[string]any
	scalarCols := map[string]bool{}
	truncated := false
	resultRows := 0

	for res.HasNext() {
		if len(nodes) >= budget.MaxNodes || len(edges) >= budget.MaxEdges || len(rows) >= budget.MaxNodes {
			truncated = true
			break
		}
		// A row error is returned, never read as end-of-results: a partial graph
		// presented as complete is indistinguishable from a real answer.
		vals, err := res.Next()
		if errors.Is(err, ErrResultLimit) {
			truncated = true
			break
		}
		if err != nil {
			return explore.Result{}, fmt.Errorf("execCypher: %w", err)
		}
		resultRows++
		m := rowMap(cols, vals)
		m = flattenPaths(m)
		// Nodes, then relationships, then scalars. A relationship's endpoints are
		// resolved after the last row, so an endpoint returned in a later row, or
		// not returned at all, still names its node.
		for _, v := range m {
			typed, ok := v.(explore.NodeValue)
			if !ok {
				continue
			}
			id := strVal(typed.Properties["id"])
			if id == "" || seenNodes[id] {
				continue
			}
			seenNodes[id] = true
			nodeByInternalID[typed.ID] = id
			n := explore.Node{
				ID:         id,
				Name:       strVal(typed.Properties["name"]),
				Type:       nodeType(typed.Label, typed.Properties),
				Provider:   strVal(typed.Properties["provider"]),
				Region:     strVal(typed.Properties["region"]),
				AccountID:  strVal(typed.Properties["account_id"]),
				Score:      intVal(typed.Properties["score"]),
				ScoreKnown: graphScoreKnown(typed.Label, typed.Properties, "score"),
			}
			readSignals(&n, typed.Properties)
			nodes = append(nodes, n)
		}
		for _, v := range m {
			typed, ok := v.(explore.RelValue)
			if !ok {
				continue
			}
			// Generic Edge table stores the semantic type in the edge_type property.
			edgeLabel := typed.Label
			if edgeLabel == "Edge" {
				if et, ok := typed.Properties["edge_type"].(string); ok && et != "" {
					edgeLabel = et
				}
			}
			// confidence rides along when the rel table declares it (ContainsData,
			// FederatedAccess, the IaC ownership edges). Projecting it here is what
			// makes "asserted vs guessed" visible at the point of display instead of
			// being recomputed or silently lost.
			confidence, _ := typed.Properties["confidence"].(string)
			edges = append(edges, explore.Edge{EdgeType: edgeLabel, Confidence: confidence})
			ends = append(ends, [2]explore.ElementID{typed.SourceID, typed.DestinationID})
		}
		// Third pass: scalar/tabular columns (anything that isn't a node or
		// relationship) — aggregates and bare-property RETURNs. Without this a
		// query like `RETURN count(r)` produced an empty graph.
		scalarRow := map[string]any{}
		for k, v := range m {
			if _, isNode := v.(explore.NodeValue); isNode {
				continue
			}
			if _, isRel := v.(explore.RelValue); isRel {
				continue
			}
			scalarRow[k] = v
			scalarCols[k] = true
		}
		if len(scalarRow) > 0 {
			rows = append(rows, scalarRow)
		}
	}

	// An endpoint the result returned resolves to its node; one it did not
	// (the internet sentinel matched anonymously) is read from the graph, so
	// no edge points at an empty id.
	nodeKey := func(id explore.ElementID) string {
		if k, ok := nodeByInternalID[id]; ok {
			return k
		}
		k, _ := q.NodeKey(id)
		return k
	}
	for i := range edges {
		edges[i].SrcID, edges[i].DstID = nodeKey(ends[i][0]), nodeKey(ends[i][1])
	}

	columns := make([]string, 0, len(scalarCols))
	for _, c := range cols {
		if scalarCols[c] {
			columns = append(columns, c)
		}
	}

	return explore.Result{Nodes: nodes, Edges: dedupeEdges(edges), Rows: rows, Columns: columns, Truncated: truncated, ResultRows: &resultRows}, nil
}

// blastRadiusCountCap is the node budget for blast-radius counting.
// Covers all blastPoints() band thresholds (max meaningful band = 50+ nodes).
const blastRadiusCountCap = graphschema.BlastNodeBudget

// blastHop runs one blast-walk hop from frontier over every blastHopQueries
// entry and returns each newly reached id (marking it in seen), stopping early
// once seen holds limit ids that counted accepts. capped reports that the
// limit cut the hop short.
// A row-iteration error is returned, never treated as the end of the rows: a
// short read here is an UNDER-count of blast radius, the unsafe direction for
// the gate it feeds.
func blastHop(q GraphQuerier, frontier []string, seen map[string]bool, limit int, counted func(string) bool) (next []string, capped bool, err error) {
	n := 0
	for id := range seen {
		if counted(id) {
			n++
		}
	}
	idList := make([]any, len(frontier))
	for i, id := range frontier {
		idList[i] = id
	}
	args := map[string]any{"ids": idList}
	for _, query := range blastHopQueries {
		res, err := q.Query(query, args)
		if err != nil {
			return nil, false, fmt.Errorf("blastHop query: %w", err)
		}
		for res.HasNext() {
			// Each hop query projects a single column (m.id), read by index.
			vals, rowErr := res.Next()
			if rowErr != nil {
				res.Close()
				return nil, false, fmt.Errorf("blastHop next row: %w", rowErr)
			}
			if len(vals) == 0 {
				continue
			}
			id := strVal(vals[0])
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			next = append(next, id)
			if counted(id) {
				n++
			}
			if n >= limit {
				res.Close()
				return next, true, nil
			}
		}
		res.Close()
	}
	return next, false, nil
}

// blastRadiusCount returns how many nodes seedID reaches in depth hops, capped
// at blastRadiusCountCap (a capped count is still a lower bound, and the cap
// sits above every blastPoints band).
func blastRadiusCount(q GraphQuerier, seedID string, depth int) (int, error) {
	if depth <= 0 || depth > 5 {
		depth = 2
	}
	seen := map[string]bool{seedID: true}
	frontier := []string{seedID}
	// The budget counts what the walk reports, as the other two walks do:
	// neither the seed nor a sentinel spends it.
	reported := func(id string) bool { return id != seedID && !isSentinelID(id) }
	for d := 0; d < depth && len(frontier) > 0; d++ {
		// The frontier never exceeds maxQueryItems uncapped: the walk would
		// have counted blastRadiusCountCap (== maxQueryItems) assets first,
		// sentinels being a handful.
		next, capped, err := blastHop(q, frontier, seen, blastRadiusCountCap, reported)
		if err != nil {
			return 0, fmt.Errorf("blastRadiusCount hop %d: %w", d+1, err)
		}
		if capped {
			return blastRadiusCountCap, nil
		}
		frontier = next
	}
	return countReached(seen, seedID, isSentinelID)
}

// blastRadiusGraph is the Go-orchestrated implementation of the blast_radius and
// full_blast_radius_3hop named queries: it seeds and traverses across every
// The graph engine node label, not just the generic Asset label — a Cypher form
// hardcoded to Asset would silently return empty for a
// k8s_*/subnet/ec2_instance/security_group seed id. Each edge is walked in its attacker
// direction (blastWalkDir).
//
// Edge types are captured in a typed second pass (blastRadiusEdges) once the
// visited node set is final: the hop queries return ids only, and the label is
// always known in Go from engineRelSpec, exactly like neighbors() does for the
// structured expand view.
func blastRadiusGraph(q GraphQuerier, seedID string, hops int, budget QueryBudget) (explore.Result, error) {
	if hops <= 0 || hops > 5 {
		hops = 1
	}
	budget = budget.Clamp()
	nodeCap := budget.MaxNodes

	seedNodes, err := matchSeed(q, []string{seedID}, nil, "", 1)
	if err != nil {
		return explore.Result{}, fmt.Errorf("blastRadiusGraph: seed: %w", err)
	}
	if len(seedNodes) == 0 {
		// No match under any label — fail open like matchSeed, not an error.
		return explore.Result{}, nil
	}

	seen := map[string]bool{seedID: true}
	frontier := []string{seedID}
	truncated := false
	for d := 0; d < hops && len(frontier) > 0 && len(seen) < nodeCap; d++ {
		if len(frontier) > maxQueryItems {
			frontier = frontier[:maxQueryItems]
			truncated = true
		}
		next, capped, err := blastHop(q, frontier, seen, nodeCap, func(string) bool { return true })
		if err != nil {
			return explore.Result{}, fmt.Errorf("blastRadiusGraph hop %d: %w", d+1, err)
		}
		truncated = truncated || capped
		frontier = next
	}

	visitedIDs := make([]string, 0, len(seen))
	for id := range seen {
		visitedIDs = append(visitedIDs, id)
	}
	if len(visitedIDs) > maxQueryItems {
		truncated = true
	}

	// Batch node hydration: one bounded pass over the final visited set, not
	// per-hop — matchSeed already fans out per label with the right column set
	// for each (seedCols vs seedColsBasic).
	nodes, err := matchSeed(q, visitedIDs, nil, "", nodeCap)
	if err != nil {
		return explore.Result{}, fmt.Errorf("blastRadiusGraph: hydrate: %w", err)
	}

	edges, err := blastRadiusEdges(q, visitedIDs, budget.MaxEdges)
	if err != nil {
		return explore.Result{}, fmt.Errorf("blastRadiusGraph: edges: %w", err)
	}

	truncated = truncated || len(seen) >= nodeCap || len(edges) >= budget.MaxEdges
	return explore.Result{Nodes: nodes, Edges: edges, Truncated: truncated}, nil
}

// blastRadiusEdges resolves typed edges between nodes in the visited set,
// one bounded query per loaded rel table (engineRelSpec — every rel actually
// loaded into the graph engine, not just the curated Expand-flagged subset neighbors()
// uses for the structured UI: blast radius needs to be as comprehensive as
// the untyped hop-BFS that found these nodes in the first place). Endpoints
// are constrained to the visited id set on both sides so this stays a bounded
// lookup, not a full traversal — safe because the rel table (and therefore its
// From/To labels) is always known in Go, never inferred via type()/label().
func blastRadiusEdges(q GraphQuerier, ids []string, limit int) ([]explore.Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > maxQueryItems {
		ids = ids[:maxQueryItems]
	}
	idList := make([]any, len(ids))
	for i, id := range ids {
		idList[i] = id
	}
	args := map[string]any{"ids": idList}

	var edges []explore.Edge
	for relTable, spec := range engineRelSpec {
		if len(edges) >= limit {
			break
		}
		query := fmt.Sprintf(
			`MATCH (n:%s)-[:%s]->(m:%s) WHERE n.id IN $ids AND m.id IN $ids RETURN n.id AS src_id, m.id AS dst_id LIMIT %d`,
			quoteLabel(spec.from), relTable, quoteLabel(spec.to), limit)
		res, err := q.Query(query, args)
		if err != nil {
			return nil, fmt.Errorf("blastRadiusEdges %s: %w", relTable, err)
		}
		cols := res.Columns()
		for res.HasNext() {
			vals, rowErr := res.Next()
			if rowErr != nil {
				res.Close()
				return nil, fmt.Errorf("blastRadiusEdges %s: %w", relTable, rowErr)
			}
			m := rowMap(cols, vals)
			edges = append(edges, explore.Edge{
				SrcID: strVal(m["src_id"]), DstID: strVal(m["dst_id"]), EdgeType: relTable,
			})
			if len(edges) >= limit {
				break
			}
		}
		res.Close()
	}
	return edges, nil
}

func internetReachable(q GraphQuerier, id string) (bool, error) {
	res, err := q.Query(
		`MATCH (a:Asset {id: $id})-[:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN count(*) AS n LIMIT 1`,
		map[string]any{"id": id})
	if err != nil {
		return false, fmt.Errorf("internetReachable: query: %w", err)
	}
	defer res.Close()
	if !res.HasNext() {
		return false, fmt.Errorf("internetReachable: missing count row")
	}
	vals, err := res.Next()
	if err != nil {
		return false, fmt.Errorf("internetReachable: %w", err)
	}
	n, ok := rowMap(res.Columns(), vals)["n"].(int64)
	if !ok {
		return false, fmt.Errorf("internetReachable: invalid count value")
	}
	return n > 0, nil
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

// intVal coerces an engine numeric value (INT32 surfaces as int64/int32) to int.
func intVal(v any) int {
	switch n := v.(type) {
	case int64:
		return int(n)
	case int32:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

// Read-only Cypher enforcement lives in the shared graphquery package (an
// allowlist, not a keyword denylist) so every entry point — this service, the
// RPC handler, explore, mcp and savedquery — validates identically. See
// graphquery.IsReadOnly.

// flattenPaths replaces each path column (MATCH p = …, RETURN p) with its nodes
// and relationships as separate entries, so a returned path renders as the
// graph it walks rather than being skipped as an unknown value.
func flattenPaths(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for col, v := range m {
		path, ok := v.(explore.PathValue)
		if !ok {
			out[col] = v
			continue
		}
		for i, n := range path.Nodes {
			out[fmt.Sprintf("%s.node%d", col, i)] = n
		}
		for i, r := range path.Relationships {
			out[fmt.Sprintf("%s.rel%d", col, i)] = r
		}
	}
	return out
}

// nodeType is the asset type a result node reports. The Repo table has no type
// column, so a repo would otherwise come back untyped.
func nodeType(label string, props map[string]any) string {
	if t := strVal(props["type"]); t != "" {
		return t
	}
	if label == NodeRepo {
		return "github_repo"
	}
	return ""
}

// dedupeEdges drops repeated edges. OPTIONAL MATCH fan-out returns the same
// relationship on every row it joins, which would draw and count it many times.
func dedupeEdges(edges []explore.Edge) []explore.Edge {
	type key struct{ src, dst, typ string }
	seen := make(map[key]bool, len(edges))
	out := edges[:0:0]
	for _, e := range edges {
		k := key{e.SrcID, e.DstID, e.EdgeType}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, e)
	}
	return out
}
