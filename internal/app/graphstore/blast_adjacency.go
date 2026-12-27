package graphstore

// blast_adjacency.go — the retained Go-side adjacency engineBlastProvider.BlastRadius
// (cmd/graph/engine_blast.go) walks instead of querying the graph engine. Built once per
// successful topology build from the exact asset/edge slices
// SyncFromSources/LoadFromSnapshot already hold in memory — no extra ClickHouse
// read, no graph engine query — and kept on Service until the next build replaces it.
//
// Deliberately NOT shared with bfs.go's adjIndex: that structure answers "whose
// score reaches this node" (direction per graphschema.DirectionFor, sorted for a
// truncation budget), a different question from BlastRadius's "what does an
// attacker holding this node reach" (direction per blastWalkDir). Sharing them
// would couple two traversals with different semantics for no real gain.

import (
	"context"
	"errors"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// blastNeighbor is one walkable edge in the retained blast-radius adjacency.
// reversed marks an edge walked dst→src (blastWalkDir), so it can be reported
// in its stored orientation.
type blastNeighbor struct {
	id       string
	edgeType string
	reversed bool
}

// blastNodeMeta is the fixed subset of asset fields a reached node needs to be
// rendered as an asset.Asset by engineBlastProvider.BlastRadius. It is
// deliberately limited to the fields BlastRadius renders: widening it to the full
// asset.Asset would change BlastRadius's output.
type blastNodeMeta struct {
	name, typ, provider, accountID, region string
	// floorMeta holds the node's graphschema.BlastLowerBoundMetadataKeys it
	// was loaded with (a workflow's runners), nil when it has none.
	floorMeta map[string]string
}

// blastAdjacency is the retained, directed adjacency engineBlastProvider.BlastRadius
// walks in Go instead of calling the graph engine's Neighbors. Replaced wholesale — never
// mutated in place — by the next successful topology build, the same discipline
// lastScores/lastOverlay/lastNodeIDs already follow.
//
// Scope is graphschema.LoadedRels(), NOT ExpandRels(). ExpandRels excludes
// ConnectedViaSG so a UI drill-down doesn't fan out through a shared
// security-group hub — a human-ergonomics rationale that does not transfer to
// blast radius shown to the person approving a fix, where UNDER-counting
// reach is the unsafe direction: shared SG membership is not itself a path,
// but it is kept as an upper bound so the reach of a change they are asked to
// approve is never understated. LoadedRels also
// matches the scope blastRadiusCount already uses, keeping one consistent
// definition.
//
// An edge is admitted only when BOTH:
//  1. relTableForEdge(e) != "" — it is a rel table actually loaded into the graph engine
//     (reusing relTableForEdge, the same routing authority buildEdgeRows uses).
//  2. both endpoints are in the loaded node set (post filterEngineAssets) — the
//     same gate loadGraph's rel filter applies. Skipping this would let the
//     Go adjacency reach nodes real graph engine traversal never could, since COPY
//     silently drops any edge whose endpoint asset was pruned.
type blastAdjacency struct {
	out  map[string][]blastNeighbor
	meta map[string]blastNodeMeta
	// pruned holds the loaded nodes that lost a walkable neighbour because its
	// far endpoint was pruned (filterEngineAssets). Their out-lists are a lower
	// bound, so a walk through one is not a measurement of what they reach.
	pruned map[string]bool
	// unconfirmed holds the loaded nodes whose edges of some type were not all
	// re-read (unconfirmedSources), and both ends of every unconfirmed edge
	// (graphschema.EdgeUnconfirmed), which the walk does not follow: a walk
	// holding one counts a lower bound (graphschema.BlastUnconfirmedNote).
	unconfirmed map[string]bool
	// gates are the load balancers' and target groups' target gates
	// (asset.TargetGates over the load before filterEngineAssets): a walk
	// holding one it fails counts a lower bound
	// (graphschema.BlastUnresolvedTargetNote), as the ClickHouse walk does.
	gates map[string]asset.TargetGate
}

// buildBlastAdjacency builds the retained adjacency from the exact
// (post-filterEngineAssets) asset slice and the full edge slice a topology build
// already holds in memory, with the target gates of the whole load.
func buildBlastAdjacency(assets []asset.Asset, edges []asset.Edge, gates map[string]asset.TargetGate) *blastAdjacency {
	nodeLabels := make(map[string]string, len(assets))
	meta := make(map[string]blastNodeMeta, len(assets))
	for i := range assets {
		a := &assets[i]
		if nodeLabels[a.ID] != "" || !csvSafeID(a.ID) {
			continue
		}
		if _, loaded := nodeUnwindQ[NodeLabelFor(a.Type)]; !loaded {
			continue
		}
		nodeLabels[a.ID] = NodeLabelFor(a.Type)
		meta[a.ID] = blastNodeMeta{
			name:      a.Name,
			typ:       a.Type,
			provider:  string(a.Provider),
			accountID: a.AccountID,
			region:    a.Region,
			floorMeta: floorMetadata(a.Metadata),
		}
	}

	out := make(map[string][]blastNeighbor)
	pruned := make(map[string]bool)
	unconfirmed := unconfirmedSources(assets)
	for _, e := range edges {
		rel := relTableForEdge(e)
		if rel == "" {
			continue // not loaded into the graph engine — never a real BlastRadius hop today
		}
		dir := blastWalkDir(e.EdgeType)
		if dir == graphschema.DirNone {
			continue
		}
		if classifyRelEndpoints(engineRelSpec[rel], e.SrcID, e.DstID, nil, nodeLabels) != relRowLoads {
			// One endpoint pruned by filterEngineAssets — COPY would drop this
			// edge too. The loaded endpoint now under-reports what it reaches.
			if dir != graphschema.DirReverse {
				pruned[e.SrcID] = true
			}
			if dir != graphschema.DirForward {
				pruned[e.DstID] = true
			}
			continue
		}
		if graphschema.EdgeUnconfirmed(e.Properties) {
			// Neither running nor stopped: not a hop, and neither end's count
			// is a measurement.
			unconfirmed[e.SrcID], unconfirmed[e.DstID] = true, true
			continue
		}
		if dir != graphschema.DirReverse {
			out[e.SrcID] = append(out[e.SrcID], blastNeighbor{id: e.DstID, edgeType: e.EdgeType})
		}
		if dir != graphschema.DirForward {
			out[e.DstID] = append(out[e.DstID], blastNeighbor{id: e.SrcID, edgeType: e.EdgeType, reversed: true})
		}
	}
	for id := range unconfirmed {
		if _, loaded := meta[id]; !loaded {
			delete(unconfirmed, id)
		}
	}
	return &blastAdjacency{out: out, meta: meta, pruned: pruned, unconfirmed: unconfirmed, gates: gates}
}

// nodeIDs is the membership side of the reach cache. Reuse the adjacency's
// COPY-compatible membership instead of assuming every input asset loaded.
func (a *blastAdjacency) nodeIDs() []string {
	ids := make([]string, 0, len(a.meta))
	for id := range a.meta {
		ids = append(ids, id)
	}
	return ids
}

// assetFromMeta synthesizes the asset.Asset engineBlastProvider.BlastRadius needs
// for id from the retained meta map plus nodeSignalsCache. RiskScore is set from
// NodeSignals.MaxScore, not asset.RiskScore, mirroring the pre-existing graph-engine-path
// mapping (used for TopReachable ranking) — preserved deliberately rather than
// "fixed" as a side effect of moving the traversal off the graph engine.
func (s *Service) assetFromMeta(id string, adj *blastAdjacency) asset.Asset {
	m := adj.meta[id]
	a := asset.Asset{
		ID:        id,
		Name:      m.name,
		Type:      m.typ,
		Provider:  asset.Provider(m.provider),
		AccountID: m.accountID,
		Region:    m.region,
		Metadata:  m.floorMeta,
	}
	if v, ok := s.nodeSignalsCache.Load(id); ok {
		a.RiskScore = uint8(v.(NodeSignals).MaxScore)
	}
	return a
}

// BlastSeed resolves seedID against the retained adjacency's node set. ok=false
// means seedID is not a loaded node (pruned by filterEngineAssets, unknown to the
// graph, or no successful topology build has completed yet); the caller
// (engineBlastProvider.BlastRadius) then falls back to the ClickHouse BFS.
func (s *Service) BlastSeed(seedID string) (asset.Asset, bool) {
	adj := s.blastAdj.Load()
	if adj == nil {
		return asset.Asset{}, false
	}
	if _, ok := adj.meta[seedID]; !ok {
		return asset.Asset{}, false
	}
	return s.assetFromMeta(seedID, adj), true
}

// TryBlastExpand returns, from the retained Go adjacency, the walkable
// (blastWalkDir), LoadedRels()-scoped edges and deduplicated reached-node
// assets for the given frontier ids, and whether any of ids lost a walkable
// neighbour to pruning (lowerBound: the expansion undercounts). Both come
// from one load of the adjacency, so a topology swap cannot mix generations
// between them. ok=false means no topology build has completed yet
// (adjacency is nil); the caller falls back to the ClickHouse BFS.
func (s *Service) TryBlastExpand(ids []string) (edges []asset.Edge, nodes []asset.Asset, lowerBound, ok bool) {
	adj := s.blastAdj.Load()
	if adj == nil {
		return nil, nil, false, false
	}
	for _, id := range ids {
		if adj.pruned[id] || adj.unconfirmed[id] {
			lowerBound = true
			break
		}
	}
	seenNode := make(map[string]bool, len(ids))
	for _, id := range ids {
		for _, nb := range adj.out[id] {
			e := asset.Edge{SrcID: id, DstID: nb.id, EdgeType: nb.edgeType}
			if nb.reversed {
				e.SrcID, e.DstID = nb.id, id
			}
			edges = append(edges, e)
			if seenNode[nb.id] {
				continue
			}
			seenNode[nb.id] = true
			nodes = append(nodes, s.assetFromMeta(nb.id, adj))
		}
	}
	return edges, nodes, lowerBound, true
}

// count is measure without its lower-bound reason.
func (a *blastAdjacency) count(ctx context.Context, seed string, depth int) (int, error) {
	n, _, err := a.measure(ctx, seed, depth)
	return n, err
}

// measure uses a single immutable adjacency for every hop, so a graph swap
// cannot mix generations. Allocation is bounded by the same node cap as the
// native walk. lowerBound is asset.BlastLowerBound over every node the walk
// holds, the seed among them, as the ClickHouse walk decides it.
func (a *blastAdjacency) measure(ctx context.Context, seed string, depth int) (n int, lowerBound string, err error) {
	if depth <= 0 || depth > 5 {
		depth = 2
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	sentinel := func(id string) bool {
		return isSentinelID(id) || graphschema.IsSentinelNodeType(a.meta[id].typ)
	}
	seen := map[string]bool{seed: true}
	reached := 0 // assets the walk counts: neither the seed nor a sentinel
	frontier := []string{seed}
	for hop := 0; hop < depth && len(frontier) > 0; hop++ {
		var next []string
		for _, id := range frontier {
			if a.pruned[id] {
				// It lost a walkable neighbour to filterEngineAssets, so what it
				// reaches here is a lower bound: ClickHouse holds the rest.
				return 0, "", errPrunedReach
			}
			for i, neighbor := range a.out[id] {
				if i%1024 == 0 {
					if err := ctx.Err(); err != nil {
						return 0, "", err
					}
				}
				if seen[neighbor.id] {
					continue
				}
				seen[neighbor.id] = true
				if !sentinel(neighbor.id) {
					reached++
				}
				// The budget counts what the walk reports: a sentinel on the
				// way never uses it, so a cut walk always reads the budget.
				if reached >= blastRadiusCountCap {
					return blastRadiusCountCap, cappedLowerBound(a.lowerBound(seen)), nil
				}
				next = append(next, neighbor.id)
			}
		}
		frontier = next
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	n, err = countReached(seen, seed, sentinel)
	if err != nil {
		return 0, "", err
	}
	return n, a.lowerBound(seen), nil
}

// lowerBound is the floor reason of the nodes in seen, from their types and
// the metadata they were loaded with (graphschema.BlastLowerBoundReasonOf),
// and graphschema.BlastUnconfirmedNote beside it when seen holds an
// unconfirmed source: both are named, sorted, as the ClickHouse walk names
// them (asset.BlastLowerBoundOf), so an identity note never hides the images
// the walk did not count, and the reason is the same on every call.
func (a *blastAdjacency) lowerBound(seen map[string]bool) string {
	unconfirmed := false
	var why []string
	for id := range seen {
		m := a.meta[id]
		if r := graphschema.BlastLowerBoundReasonOf(m.typ, m.floorMeta); r != "" && !slices.Contains(why, r) {
			why = append(why, r)
		}
		unconfirmed = unconfirmed || a.unconfirmed[id]
	}
	slices.Sort(why)
	if unconfirmed {
		why = append(why, graphschema.BlastUnconfirmedNote)
	}
	// A workload running as an identity the graph does not hold is the floor
	// the ClickHouse walk names last (asset.Service.blastLowerBound). Every
	// inventoried principal type is always loaded (graphschema.LoadRule), so
	// one the adjacency lacks is one the inventory lacks.
	why = append(why, graphschema.BlastExecRoleMissingReason(a.missingExecRoles(seen)))
	out := graphschema.BlastLowerBoundJoin(why...)
	// The target floor stands only when nothing else does, and a grant on
	// every secret is named first: the ClickHouse walk's order
	// (asset.Service.blastLowerBound, BlastRadiusDir).
	if out == "" && a.targetFloor(seen) {
		out = graphschema.BlastUnresolvedTargetNote
	}
	if seen[secretWildcardID] {
		out = graphschema.WithSecretWildcard(out)
	}
	return out
}

// missingExecRoles are the identities the nodes in seen declare they run as
// (graphschema.ExecRoleKey) that the walk did not reach and the adjacency
// does not hold.
func (a *blastAdjacency) missingExecRoles(seen map[string]bool) []string {
	var out []string
	for id := range seen {
		role := a.meta[id].floorMeta[graphschema.ExecRoleKey]
		if role == "" || role == id || seen[role] {
			continue
		}
		if _, held := a.meta[role]; !held {
			out = append(out, role)
		}
	}
	return out
}

// floorMetadata keeps the graphschema.BlastLowerBoundMetadataKeys of meta,
// nil when it has none.
func floorMetadata(meta map[string]string) map[string]string {
	var out map[string]string
	for _, k := range graphschema.BlastLowerBoundMetadataKeys() {
		if v, ok := meta[k]; ok {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// targetFloor reports a walk holding a load balancer or target group whose
// target gate it fails: registrations or listeners unread, a target outside
// the inventory, or an IP target whose holder the walk does not hold.
func (a *blastAdjacency) targetFloor(seen map[string]bool) bool {
	held := func(id string) bool { return seen[id] }
	for id := range seen {
		if g, ok := a.gates[id]; ok && g.Floors(held) {
			return true
		}
	}
	return false
}

// errPrunedReach: the walk expanded a node that lost a walkable neighbour to
// pruning, so its count is a lower bound and ClickHouse must answer.
var errPrunedReach = errors.New("graphstore: the blast walk crossed a pruned neighbour")

// errOnlySentinels: the walk reached nodes, every one of them a sentinel, so
// its count of 0 is not a measurement (asset.BlastOnlySentinels).
var errOnlySentinels = errors.New("graphstore: the blast walk reached only sentinels")

// countReached counts the reached nodes that are assets: not the seed, not a
// sentinel. Reaching only sentinels is errOnlySentinels, never a 0.
func countReached(seen map[string]bool, seed string, sentinel func(string) bool) (int, error) {
	n := 0
	for id := range seen {
		if id != seed && !sentinel(id) {
			n++
		}
	}
	if n == 0 && len(seen) > 1 {
		return 0, errOnlySentinels
	}
	return n, nil
}

// cappedLowerBound is why a walk stopped at its budget is a floor: the
// budget, and an identity's unmodelled grants too when it holds one.
func cappedLowerBound(identity string) string {
	return graphschema.BlastFloorReason(true, identity)
}
